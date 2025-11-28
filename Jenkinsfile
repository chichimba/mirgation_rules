pipeline {
    agent any
    
    parameters {
        choice(
            name: 'ENVIRONMENT',
            choices: ['DEV', '1SL'],
            description: 'Выберите окружение для деплоя правил Semgrep'
        )
    }
    
    environment {
        PYTHON_VERSION = '3.11'
        VENV_DIR = "${WORKSPACE}/.venv"
        
        // URLs для окружений
        OCTAVIUS_DEV_URL = 'https://octavius-dev.public.dh-ext.dev.local'
        OCTAVIUS_PROD_URL = 'https://octavius.public.dh-ext.dev.local'

        
        // SSL verification
        OCTAVIUS_VERIFY = "${params.ENVIRONMENT == 'DEV' ? 'false' : 'true'}"
        
        // Настройки повторных попыток и параллелизма
        OCTAVIUS_RETRY = '3'
        OCTAVIUS_MAX_CONCURRENT = '10'
    }
    
    options {
        buildDiscarder(logRotator(numToKeepStr: '30', daysToKeepStr: '90'))
        timestamps()
        timeout(time: 30, unit: 'MINUTES')
        disableConcurrentBuilds()
    }
    
    stages {
        stage('Миграция правил') {
            steps {
                script {
                    echo "Окружение: ${params.ENVIRONMENT}"
                    echo "Директория: ${env.RULES_DIR}"
                    echo "URL: ${env.OCTAVIUS_URL}"
                    // Получаем токен из Jenkins Credentials
                    def credentialId = params.ENVIRONMENT == 'DEV' ? 'octavius-dev-token' : 'octavius-prod-token'
                    withCredentials([string(credentialsId: credentialId, variable: 'OCTAVIUS_TOKEN')]) {
                        sh """
                            python3 -m pip install --upgrade pip -q
                            python3 -m pip install aiohttp PyYAML -q
                            curl -s -o /tmp/main.py https://code.dev.gazprom-neft.ru/CIB/devops/semgrep-rules/main.py
                            cd "${WORKSPACE}/${env.RULES_DIR}"
                            export OCTAVIUS_TOKEN="${OCTAVIUS_TOKEN}"
                            export OCTAVIUS_URL="${env.OCTAVIUS_URL}"
                            export OCTAVIUS_VERIFY="${env.OCTAVIUS_VERIFY}"
                            export OCTAVIUS_RETRY="${env.OCTAVIUS_RETRY}"
                            export OCTAVIUS_MAX_CONCURRENT="${env.OCTAVIUS_MAX_CONCURRENT}"
                            python3 /tmp/main.py
                        """
                    }
                }
            }
        }
    }
    
    post {
        success {
            script {
                def rulesCount = sh(
                    script: "find ${env.RULES_DIR} -name '*.yaml' -o -name '*.yml' | wc -l",
                    returnStdout: true
                ).trim()
                
                echo "Деплой успешен"
                echo "Окружение: ${params.ENVIRONMENT}"
                echo "URL: ${env.OCTAVIUS_URL}"
                echo "Файлов правил: ${rulesCount}"
                echo "Build: #${env.BUILD_NUMBER}"
            }
        }
        
        failure {
            script {
                echo "Деплой провален"
                echo "Окружение: ${params.ENVIRONMENT}"
                echo "Build: #${env.BUILD_NUMBER}"
                echo "Проверьте логи выше"
            }
        }
    }
}
