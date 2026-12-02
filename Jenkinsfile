// Declarative pipeline: each stage calls ci.py, the same script GitHub Actions runs.
// Agent needs Python 3.11+ and Docker; the k8s stage also needs kubectl + k3d with a k3d-* context.

def ci(String stages) {
  if (isUnix()) { sh "${env.PY} ci.py ${stages}" } else { bat "${env.PY} ci.py ${stages}" }
}

pipeline {
  agent any
  options {
    timestamps()
    timeout(time: 40, unit: 'MINUTES')
    buildDiscarder(logRotator(numToKeepStr: '20'))
  }
  stages {
    stage('Setup') {
      steps {
        script {
          env.PY = isUnix() ? '.venv/bin/python' : '.venv\\Scripts\\python.exe'
          if (isUnix()) {
            sh 'python3 -m venv .venv && .venv/bin/python -m pip install -q -e ".[dev]"'
          } else {
            bat 'python -m venv .venv && .venv\\Scripts\\python.exe -m pip install -q -e ".[dev]"'
          }
        }
      }
    }
    stage('Lint + unit')       { steps { script { ci('lint unit') } } }
    stage('Alert rule tests')  { steps { script { ci('rules') } } }
    stage('Image')             { steps { script { ci('build scan') } } }
    stage('Compose e2e')       { steps { script { ci('compose') } } }
    stage('Kubernetes (k3d)')  { steps { script { ci('k8s') } } }
  }
  post {
    always {
      junit allowEmptyResults: true, testResults: 'reports/*.xml'
      archiveArtifacts allowEmptyArchive: true, artifacts: 'reports/**'
    }
  }
}
