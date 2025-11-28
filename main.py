from pathlib import Path
import yaml
import re
import json
import aiohttp
import asyncio
import os
import sys
import subprocess
from typing import Set, Dict, Any, Optional
from contextlib import asynccontextmanager


# Keycloak configuration
KEYCLOAK_URL = "https://keycloak-octavius.apps.dh-ext.dev.local/realms/dojo-realm/protocol/openid-connect/token"
CLIENT_ID = os.environ.get("KEYCLOAK_CLIENT_ID", "dojo-client")
CLIENT_SECRET = os.environ.get("KEYCLOAK_CLIENT_SECRET", "")
USERNAME = os.environ.get("KEYCLOAK_USERNAME", "")
PASSWORD = os.environ.get("KEYCLOAK_PASSWORD", "")

BASE_URL = os.environ.get("OCTAVIUS_URL", "https://octavius-dev.public.dh-ext.dev.local/semgrep")
VERIFY_SSL = os.environ.get("OCTAVIUS_VERIFY", "true").lower() not in ("0", "false", "no")
RETRY_LIMIT = int(os.environ.get("OCTAVIUS_RETRY", "3"))
MAX_CONCURRENT = int(os.environ.get("OCTAVIUS_MAX_CONCURRENT", "10"))
sem = asyncio.Semaphore(MAX_CONCURRENT)

# Global variable for access token
ACCESS_TOKEN = None
HEADERS = None


async def get_keycloak_token() -> str:
    """Получить Bearer токен из Keycloak."""
    print("Получение Bearer токена из Keycloak...")
    
    data = {
        "client_id": CLIENT_ID,
        "grant_type": "password",
        "username": USERNAME,
        "password": PASSWORD
    }
    
    # Добавляем client_secret если он есть
    if CLIENT_SECRET:
        data["client_secret"] = CLIENT_SECRET
    
    async with aiohttp.ClientSession() as session:
        try:
            async with session.post(
                KEYCLOAK_URL,
                data=data,
                ssl=VERIFY_SSL
            ) as response:
                if response.status == 200:
                    result = await response.json()
                    token = result.get("access_token")
                    if token:
                        print(f"✓ Bearer токен получен успешно (длина: {len(token)} символов)")
                        return token
                    else:
                        raise Exception("access_token не найден в ответе Keycloak")
                else:
                    text = await response.text()
                    raise Exception(f"Ошибка получения токена из Keycloak: {response.status} - {text}")
        except Exception as e:
            print(f"✗ Не удалось получить токен из Keycloak: {e}")
            raise

@asynccontextmanager
async def get_session():
    async with aiohttp.ClientSession(headers=HEADERS) as session:
        yield session

async def collect_local_ids() -> Set[str]:
    local_ids = set()
    for ext in ('*.yaml', '*.yml'):
        for path in Path('.').rglob(ext):
            try:
                with path.open() as f:
                    try:
                        obj = yaml.safe_load(f)
                    except Exception:
                        obj = None
                    if obj and "rules" in obj:
                        for r in obj["rules"]:
                            if isinstance(r, dict) and "id" in r:
                                local_ids.add(r["id"])
            except Exception:
                pass
    return local_ids

async def process_files() -> None:
    async with get_session() as session:
        tasks = []
        for ext in ('*.yaml', '*.yml'):
            for path in Path('.').rglob(ext):
                task = process_yaml_rules(session, path)
                tasks.append(task)
        await asyncio.gather(*tasks)

async def main():
    global ACCESS_TOKEN, HEADERS
    
    print("Начинаем миграцию правил Semgrep...")
    
    # Получаем Bearer токен из Keycloak
    ACCESS_TOKEN = await get_keycloak_token()
    HEADERS = {"Authorization": "Bearer " + ACCESS_TOKEN, "Content-Type": "application/json"}
    
    # collect local rule ids
    print("Сбор локальных ID правил...")
    local_ids = await collect_local_ids()
    print(f"Найдено {len(local_ids)} уникальных правил в локальном репозитории")
    
    # process rules in parallel
    print("Обработка файлов правил...")
    await process_files()
    
    # handle remote rules
    print("Проверка удаленных правил в Octavius...")
    async with get_session() as session:
        remote_ids = await get_remote_rules(session)
        print(f"Найдено {len(remote_ids)} правил в Octavius")
        
        delete_tasks = []
        for rid in remote_ids:
            if rid not in local_ids:
                print(f"Удаление правила {rid} (отсутствует локально)")
                delete_tasks.append(delete_rule(session, rid))
        if delete_tasks:
            print(f"Удаление {len(delete_tasks)} устаревших правил...")
            await asyncio.gather(*delete_tasks)
        
    print("Миграция завершена успешно!")

        

async def process_yaml_rules(session: aiohttp.ClientSession, file_path: Path) -> None:
    try:
        with file_path.open() as f:
            obj = yaml.safe_load(f)
    except Exception as e:
        return
    
    if not isinstance(obj, dict) or "rules" not in obj:
        return
    # process all rules in the file
    for rule in obj["rules"]:
        if not isinstance(rule, dict):
            continue
        if "id" not in rule:
            continue

        # extract metadata separately
        metadata = rule.get("metadata", {})

        description = rule.get("message", "")
        language = "unknown"
        if "languages" in rule and isinstance(rule["languages"], (list, tuple)) and rule["languages"]:
            language = rule["languages"][0]

        cwe = 2000
        if metadata and "cwe" in metadata:
            try:
                cwe_field = metadata["cwe"]
                if isinstance(cwe_field, str):
                    m = re.match(r"CWE-(\d+)", cwe_field)
                else:
                    m = re.match(r"CWE-(\d+)", cwe_field[0])
                if m:
                    cwe = int(m.group(1))
            except Exception:
                cwe = 2000

        # build a definition object that contains only this rule
        definition = {"rules": [rule]}

        # if remote rule exists - try update, else create
        try:
            remote = await get_rule(session, rule["id"])
        except Exception:
            remote = None

        if remote is not None:
            try:
                remote_def = remote.get("definition") if isinstance(remote, dict) else None
                local_def_dump = json.dumps(definition, sort_keys=True, default=str)
                remote_def_dump = json.dumps(remote_def, sort_keys=True, default=str) if remote_def is not None else ""
                if local_def_dump != remote_def_dump:
                    print(f"Обновление правила: {rule['id']}")
                    ok = await update_rule(session, rule["id"], language, description, cwe, definition)
                    if ok:
                        print(f"Правило обновлено: {rule['id']}")
                        await add_to_pack(session, rule["id"])
                    else:
                        print(f"Не удалось обновить правило: {rule['id']}")
                else:
                    print(f"Правило не изменилось: {rule['id']}")
                    await add_to_pack(session, rule["id"])
            except Exception as e:
                print("Failed comparing/updating rule", rule.get("id"), e)
        else:
            print(f"Создание нового правила: {rule['id']}")
            id, ok = await create_rule(session, rule["id"], language, description, cwe, definition)
            if ok:
                print(f"Правило создано: {rule['id']}")
                await add_to_pack(session, id)
            else:
                print(f"Не удалось создать правило: {rule['id']}")
       
        
async def create_rule(session: aiohttp.ClientSession, name: str, language: str, description: str, cwe: int, definition: Dict[str, Any]) -> tuple[Optional[str], bool]:
    async with sem:  # Ограничиваем количество одновременных запросов
        import tempfile
        tf_name = None
        try:
            # Валидация semgrep отключена из-за проблем с доступом к semgrep.dev
            # with tempfile.NamedTemporaryFile(mode="w", delete=False, suffix=".yaml") as tf:
            #     tf_name = tf.name
            #     tf.write(json.dumps(definition, default=str))
            # 
            # # Запускаем semgrep validate асинхронно через ProcessPoolExecutor
            # loop = asyncio.get_event_loop()
            # result = await loop.run_in_executor(None, lambda: subprocess.run(["semgrep", "validate", tf_name]))
            # 
            # if result.returncode != 0:
            #     print("failed: ", name)
            #     return None, False

            # Предварительно сериализуем definition для обработки специальных типов (date, datetime и т.д.)
            definition_str = json.dumps(definition, default=str)
            definition_obj = json.loads(definition_str)
            
            data = {
                "name": name,
                "language": language,
                "description": description,
                "cwe": cwe,
                "definition": definition_obj
            }
            attempts = 0
            while attempts < RETRY_LIMIT:
                try:
                    async with session.post(
                        f"{BASE_URL}/api/v1/registry/rules",
                        json=data,
                        ssl=VERIFY_SSL
                    ) as response:
                        if response.status == 400:
                            print("Duplicate name", name)
                            return name, True
                        elif response.status in (200, 201):
                            return name, True
                        else:
                            text = await response.text()
                            print(text)
                            if attempts >= RETRY_LIMIT - 1:
                                print(f"Warning: failed to create rule {name} after {attempts + 1} attempts, skipping")
                                return None, False
                except aiohttp.ClientError as e:
                    print(f"Network error creating rule {name}: {e}")
                    if attempts >= RETRY_LIMIT - 1:
                        return None, False
                attempts += 1
                await asyncio.sleep(1)  # Небольшая задержка перед повторной попыткой
            
            return None, False
        finally:
            if tf_name and os.path.exists(tf_name):
                os.unlink(tf_name)


async def get_remote_rules(session: aiohttp.ClientSession) -> Set[str]:
    """Return set of remote rule ids/names."""
    async with sem:
        url = f"{BASE_URL}/api/v1/registry/rules"
        try:
            print(f"DEBUG: Attempting GET {url}")
            async with session.get(url, ssl=VERIFY_SSL) as response:
                print(f"DEBUG: Response status: {response.status}")
                print(f"DEBUG: Response headers: {dict(response.headers)}")
                if response.status != 200:
                    text = await response.text()
                    print(f"DEBUG: Response body (first 500 chars): {text[:500]}")
                    print(f"Failed to fetch remote rules: status={response.status}")
                    return set()
                try:
                    j = await response.json()
                    print(f"DEBUG: Parsed JSON type: {type(j)}")
                    if isinstance(j, (dict, list)):
                        print(f"DEBUG: JSON preview: {str(j)[:200]}")
                except Exception as e:
                    print(f"DEBUG: JSON parse failed: {e}")
                    return set()
                
                ids = set()
                if isinstance(j, dict):
                    # try common keys
                    candidates = []
                    if "rules" in j and isinstance(j["rules"], list):
                        candidates = j["rules"]
                    elif "items" in j and isinstance(j["items"], list):
                        candidates = j["items"]
                    else:
                        # maybe dict of rule
                        candidates = [j]
                elif isinstance(j, list):
                    candidates = j
                else:
                    candidates = []

                print(f"DEBUG: Processing {len(candidates)} candidates")
                for it in candidates:
                    if not isinstance(it, dict):
                        continue
                    rid = it.get("name") or it.get("id") or it.get("rule_id")
                    if rid:
                        ids.add(rid)
                print(f"DEBUG: Extracted {len(ids)} rule IDs")
                return ids
        except aiohttp.ClientError as e:
            print(f"Network error fetching remote rules: {e}")
            return set()


async def get_rule(session: aiohttp.ClientSession, name: str) -> Optional[Dict[str, Any]]:
    url = f"{BASE_URL}/api/v1/registry/rules/{name}"
    async with sem:
        try:
            async with session.get(url, ssl=VERIFY_SSL) as response:
                if response.status == 200:
                    try:
                        return await response.json()
                    except Exception:
                        return None
                elif response.status == 404:
                    return None
                else:
                    text = await response.text()
                    print("Failed to get rule", name, response.status, text)
                    return None
        except aiohttp.ClientError as e:
            print(f"Network error getting rule {name}: {e}")
            return None


async def update_rule(session: aiohttp.ClientSession, name: str, language: str, description: str, cwe: int, definition: Dict[str, Any]) -> bool:
    data = {
        "name": name,
        "language": language,
        "description": description,
        "cwe": cwe,
        "definition": definition
    }
    attempts = 0
    while attempts < RETRY_LIMIT:
        async with sem:
            try:
                async with session.put(f"{BASE_URL}/api/v1/registry/rules/{name}", json=data, ssl=VERIFY_SSL) as response:
                    if response.status in (200, 204):
                        return True
                    elif response.status == 404:
                        # not found - try create
                        print("Rule not found during update, creating:", name)
                        _, ok = await create_rule(session, name, language, description, cwe, definition)
                        return ok
                    elif response.status == 400:
                        print("Bad request updating", name)
                        return False
                    else:
                        text = await response.text()
                        print(text)
                        if attempts >= RETRY_LIMIT - 1:
                            print(f"Warning: failed to update rule {name} after {attempts + 1} attempts, skipping")
                            return False
            except aiohttp.ClientError as e:
                print(f"Network error updating rule {name}: {e}")
                if attempts >= RETRY_LIMIT - 1:
                    return False
        attempts += 1
        await asyncio.sleep(1)
    return False


async def delete_rule(session: aiohttp.ClientSession, name: str) -> bool:
    attempts = 0
    while attempts < RETRY_LIMIT:
        async with sem:
            try:
                async with session.delete(f"{BASE_URL}/api/v1/registry/rules/{name}", ssl=VERIFY_SSL) as response:
                    if response.status in (200, 204):
                        print("Deleted", name)
                        return True
                    else:
                        text = await response.text()
                        print("Failed to delete", name, response.status, text)
                        if attempts >= RETRY_LIMIT - 1:
                            print(f"Warning: failed to delete rule {name} after {attempts + 1} attempts, skipping")
                            return False
            except aiohttp.ClientError as e:
                print(f"Network error deleting rule {name}: {e}")
                if attempts >= RETRY_LIMIT - 1:
                    return False
        attempts += 1
        await asyncio.sleep(1)
    return False


async def add_to_pack(session: aiohttp.ClientSession, rule_id: str, pack_name: str = 'default') -> bool:
    async with sem:
        data = {
            "rules": [rule_id]
        }
        attempts = 0
        while attempts < RETRY_LIMIT:
            try:
                async with session.post(
                    f"{BASE_URL}/api/v1/registry/packs/{pack_name}/rules/add",
                    json=data,
                    ssl=VERIFY_SSL
                ) as response:
                    if response.status in (200, 201, 204):
                        return True
                    text = await response.text()
                    print(text)
                    if attempts >= RETRY_LIMIT - 1:
                        print(f"Warning: failed to add rule {rule_id} to pack {pack_name} after {attempts + 1} attempts, skipping")
                        return False
            except aiohttp.ClientError as e:
                print(f"Network error adding rule to pack: {e}")
                if attempts >= RETRY_LIMIT - 1:
                    return False
            attempts += 1
            await asyncio.sleep(1)
        return False

if __name__ == "__main__":
    asyncio.run(main())