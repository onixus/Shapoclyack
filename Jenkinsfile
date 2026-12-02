// Локальный Jenkins (http://localhost:8081) — порт .github/workflows/ci.yml.
// Все стадии крутятся в контейнерах через docker.sock хоста, поэтому на
// контроллере не нужны ни Python, ни Node, ни kubectl.
//
// Сами проверки — в scripts/ci-*.sh, общих с ci.yml: две копии одних и тех же
// команд успели разъехаться (ruff 0.15.22 против 0.15.20, agent/ не линтился
// нигде). Здесь остаётся только оркестрация контейнеров.
//
// Отличия от GitHub Actions, осознанные (таблица — в docs/development.md):
//   * нет cache-from/to type=gha — вместо него локальный кэш демона + именованные
//     volume'ы под pip/npm;
//   * synthetic-load-test (composite action) не портирован — см. stage 'Load test';
//   * образ собирается только под нативный linux/arm64, без QEMU-матрицы;
//   * стадии 'SSH deploy (live sshd)' в ci.yml нет вовсе.

def ABORT_SUPERSEDED_BUILDS = env.BRANCH_NAME != 'main'

def PIP_CACHE ='-v shapoclyack-pip-cache:/root/.cache/pip'

// Откуда Linux-узел берёт исходники: SCM-путь джобы локальный, маковский.
def GITHUB_REPO = 'https://github.com/onixus/Shapoclyack.git'

// Уникально на джобу, а не только на номер билда. В multibranch у каждой
// ветки своя нумерация с #1, поэтому общий тег означал бы, что параллельные
// сборки разных веток перетирают друг другу образ, а Smoke/E2E/Trivy молча
// проверяют чужой — это хуже падения. disableConcurrentBuilds() тут не
// помогает: он про одну джобу, а ветки это разные джобы.
def CI_SLUG = "${env.JOB_NAME}-${env.BUILD_NUMBER}".replaceAll(/[^A-Za-z0-9]+/, '-').toLowerCase()
def IMAGE_TAG = "network-scan-cli:ci-${CI_SLUG}"

// Образы, в которых идут стадии, — по digest, как и базовые образы в
// Dockerfile (#313). python:3.12-slim или aquasec/trivy:latest от билда к
// билду означали разные образы, а гейт Trivy и SBOM из такого образа
// проверяют сборку тем, что было свежим в момент запуска. Обновления
// предлагает Renovate отдельным PR; tests/test_image_pins.py не пропустит
// тег без digest. Ключи PYTHON_IMAGES — матрица стадии Tests.
def PYTHON_IMAGES = [
  '3.11': 'python:3.11-slim@sha256:da047cb8f9d1d98e5c070f5300ba9f7274e33b8fc0e5be5ed88740aed1b95ba9',
  '3.12': 'python:3.12-slim@sha256:dddfd7e07f9d15aeeca61529320492139d21cac7f0070c00609243e51e4e0016',
]
def POSTGRES_IMAGE = 'postgres:16-alpine@sha256:721873c34ceb9f8d8fc265984940dc982404c105f19ad51be9fdc5970a6080ea'
def NATS_IMAGE = 'nats:2.10.24-alpine@sha256:fd981e2ab99000964bd15286054e61fcc445732fd907db039f260fc0b824b314'
def CLICKHOUSE_IMAGE = 'clickhouse/clickhouse-server:24.8@sha256:b002e56ed5c16e224c312527f6fcba7e77216fec5d7a88a7828f59efc614feb5'
// Статический kubectl для рендера оверлеев на Linux-узле (стадия Tests);
// версия та же, что в образе контроллера (jenkins-local/Dockerfile).
def KUBECTL_IMAGE = 'registry.k8s.io/kubectl:v1.31.4@sha256:a519329b1bf8f7889e4c902f7147e6933d6a6e1dde25e8171973642396e31f0d'
// Статический helm для тестов чарта (tests/test_helm_chart.py): берётся из
// образа так же, как kubectl, и монтируется в ячейки pytest. Мажор 3 — чарт
// проверяется на нём; на helm 4 его гоняют локально.
def HELM_IMAGE = 'alpine/helm:3.17.3@sha256:d899e6316789fec04ee95300a18e454b7942539cbb3d89bde3e0655d6ca2e895'
def NODE_IMAGE = 'node:26-bookworm-slim@sha256:662933cf47f013bc8e4beb31a6116448427a82057ba7c42c97e4c5ba766504c2'
def TRIVY_IMAGE = 'aquasec/trivy:0.74.0@sha256:62b1e65e8869bc4b4c6aa4fa2b21595256c7c2f6018a9d9ad61caf87187c1969'
def SYFT_IMAGE = 'anchore/syft:v1.52.0@sha256:500e2d872ac019436926e8322b4fc1f39441d94d21f6f4046c6ff29b30e8cb02'
// Stable, not :latest: the tag stays so Renovate can see a newer release, the
// digest decides what runs. The default in scripts/ci-dast.sh is the same pin.
def ZAP_IMAGE = 'ghcr.io/zaproxy/zaproxy:stable@sha256:9624669db72f54d86c4b46a7064518bd9bf79d8c61a4c31befa9923489f328af'
// Тег при digest — для Renovate: голый name@sha256 он не видит и не
// предложит обновить (#313). Digest прежний: это и есть 10.3_p1-r1-ls235.
def SSHD_IMAGE = 'lscr.io/linuxserver/openssh-server:10.3_p1-r1-ls235@sha256:2a48f9ce01f61c1d7b376b7be99bd12801a3ecd9f339a4c7e7698d529e8d0b47'

pipeline {
  agent none

  options {
    timestamps()
    // A newer revision supersedes this branch's older validation. Abort the
    // obsolete run so it cannot hold the exact-head build behind its full suite.
    // Not on main: a quick follow-up merge must not cancel the build of the
    // commit before it, which is the record of what main actually passed.
    disableConcurrentBuilds(abortPrevious: ABORT_SUPERSEDED_BUILDS)
    buildDiscarder(logRotator(numToKeepStr: '20'))
    // 245: прежние 210 — Checks на Linux до 160 минут (pytest одной версии
    // около 105–120, feat/operator-local-xai #8 и security-audit-c77a1 #6)
    // и стадии образа на маке около 31 (main #75). DAST добавляет два бюджета
    // DAST_MINUTES (по умолчанию 15) и импорт OpenAPI (5). Без этой добавки
    // Checks у своего потолка обрывают скан таймаутом пайплайна.
    timeout(time: 245, unit: 'MINUTES')
  }

  stages {
    // Всё до тестов и веб-гейта включительно идёт на Linux-узле gaming-amd64
    // (VM Fedor), а не на маке. На маке две ячейки pytest по ~26 минут делили
    // Docker-VM и VirtioFS со всеми остальными сборками контроллера: стадия
    // Tests занимала ~54 минуты из 85 (main #75), а ветки часами стояли в
    // очереди за executor'ами мака ещё до первой стадии.
    //
    // Исходники Fedor берёт с GitHub, а не со stash'а мака: stash требует
    // executor мака, а очередь к ним и была проблемой. SCM-путь джобы —
    // локальный /Users/onixus/Git/Shapoclyack, которого на Linux нет, поэтому
    // implicit checkout здесь выключен, а ревизия та же самая: scm.extensions
    // multibranch-джобы несут SpecificRevisionBuildChooser с хешем, который
    // собирает Jenkins, и checkout с GitHub берёт ровно его. Значит, коммит
    // должен быть запушен: ветка, которая есть только локально, на этом узле
    // упадёт на checkout — громко, а не зелёным прогоном чужой ревизии.
    //
    // Стадии образа, E2E, Trivy, SBOM и нагрузки пока на маке (native arm64,
    // daemon cache), со своим implicit checkout из локального репозитория.

    // Узел живёт, только пока включены винда и VM. Без этой стадии
    // выключенная VM означала бы, что сборка молча висит в очереди до
    // общего таймаута в 90 минут. Здесь на то, чтобы узел взял сборку, есть
    // 10 минут, после чего она падает (FAILURE, не ABORTED) с сообщением,
    // что искать. Таймаут и node — в script, а не через agent и options:
    // post стадии с agent выполняется на её узле и без узла не печатает
    // ничего (билд #3 этой ветки закончился голым ABORTED). Запасного пути на
    // мак нет намеренно: сборка, которая без узла позеленела бы без тестов,
    // хуже красной.
    stage('Linux node') {
      steps {
        script {
          try {
            timeout(time: 10, unit: 'MINUTES') {
              node('gaming-amd64') {
                sh 'echo "[ci] node: $(uname -srm), docker $(docker version --format {{.Server.Version}})"'
              }
            }
          } catch (err) {
            // Ручной Abort сюда тоже попадает, но результат сборки от error
            // не улучшится: ABORTED хуже FAILURE и остаётся.
            error "gaming-amd64 did not take the build within 10 minutes (${err}): is VM Fedor running? " +
              'See the gaming-amd64 section of the local-jenkins notes (VBoxManage list runningvms on win116).'
          }
        }
      }
    }

    stage('Checks on Linux') {
      agent { label 'gaming-amd64' }
      // timeout в options стадии действует до входа в agent, то есть и на
      // ожидание узла: если хост упал между пробой выше и этой стадией,
      // сборка не висит в очереди до общего таймаута. 160 минут: pytest на
      // Fedor (6 vCPU) занимает около 105–120 минут на версию Python.
      // 140 минут оборвали security-audit-c77a1 #6 на зелёных 97%.
      // Вместе с образом на маке и DAST это остаётся в общих 245.
      options {
        skipDefaultCheckout()
        timeout(time: 160, unit: 'MINUTES')
      }
      stages {
        stage('Checkout from GitHub') {
          steps {
            script {
              // Контейнеры на этом узле идут под root (-u 0:0), как и на маке,
              // где root — сам контроллер: pip и npm пишут в системные каталоги
              // образа и в кэши /root/.cache/pip, /root/.npm. На Linux-агенте
              // docker.inside по умолчанию подставляет uid агента, и pip упал
              // бы на правах. Цена — root-файлы в воркспейсе (__pycache__,
              // отчёты), которые агент сам не удалит, поэтому воркспейс чистит
              // тот же образ под root, а не deleteDir(). Чистый воркспейс
              // обязателен: checkout не удаляет неотслеживаемое, и удалённый в
              // ревизии тест иначе прогонялся бы из прошлого билда.
              //
              // У этого шага есть и вторая роль. На Fedor включён SELinux, и
              // docker run -v без :z не читает домашний каталог агента
              // (Permission denied). docker.inside монтирует воркспейс с ,z и
              // перемечает его в container_file_t, а файлы, созданные потом
              // checkout'ом, метку каталога наследуют. На этом держится
              // scripts/ci-semgrep.sh, который монтирует воркспейс без :z.
              docker.image(PYTHON_IMAGES['3.12']).inside('-u 0:0') {
                sh 'find . -mindepth 1 -delete'
              }
              // retry — на гонку с push'ем: post-commit хук запускает сборку
              // сразу после локального коммита, а на GitHub он попадает
              // секундами позже.
              retry(3) {
                try {
                  checkout([
                    $class: 'GitSCM',
                    branches: scm.branches,
                    extensions: scm.extensions,
                    userRemoteConfigs: [[url: GITHUB_REPO]],
                  ])
                } catch (err) {
                  echo "[ci] checkout from ${GITHUB_REPO} failed (is the commit pushed?): ${err}"
                  sleep 30
                  throw err
                }
              }
              sh 'echo "[ci] revision $(git rev-parse HEAD)"'
            }
          }
        }

        stage('APEX contract') {
          steps {
            script {
              docker.image(PYTHON_IMAGES['3.12']).inside('-u 0:0') {
                sh 'python apex-contract/validate.py'
              }
            }
          }
        }

        stage('Lint (ruff)') {
          steps {
            // Команда, охват и пин — в scripts/ci-lint.sh, общем с ci.yml и обоими
            // README. Раньше копий было три, и все разошлись: здесь ruff 0.15.22,
            // в ci.yml — 0.15.20, в README — свой вызов ruff по всему дереву,
            // и ни одна не проверяла agent/. Версия — из requirements-dev.txt.
            script {
              docker.image(PYTHON_IMAGES['3.12']).inside("-u 0:0 ${PIP_CACHE}") {
                sh 'scripts/ci-lint.sh --install'
              }
            }
          }
        }

        // Quality gate. Стоит до тестов и сборки образа намеренно: находка
        // уровня ERROR роняет билд за пару минут, а не после часа сборки.
        // Оба прохода — в scripts/ci-semgrep.sh, который теперь зовёт и ci.yml:
        // эта стадия была единственной, которой в reference workflow не было.
        // Корень монтирования передаём явно: -v резолвит демон хоста, поэтому при
        // переносе стадии внутрь docker{} путь внутри контейнера смонтировал бы
        // пустоту, а semgrep вернул бы зелёное на нуле файлов. Скрипт это проверяет.
        stage('SAST (semgrep)') {
          steps {
            sh 'scripts/ci-semgrep.sh "$WORKSPACE"'
          }
          post {
            always {
              archiveArtifacts artifacts: 'semgrep.json', allowEmptyArchive: true
            }
          }
        }

        stage('Tests') {
          // Матрица снова параллельная, но без второго клона. На маке
          // параллельные ячейки получали каждая свой воркспейс и клонировали
          // репозиторий одновременно, и этот клон перемежающимся образом падал
          // с "inflate: data stream error" ещё на 154 объектах: git fsck
          // исходного репозитория чист, мелкий клон не помог, а в изоляции
          // (хост и контейнер, bind-mount и ФС контейнера, параллельно и по
          // одному) 12 попыток прошли без единого сбоя. Поэтому матрица тогда
          // стала циклом: один воркспейс — один чекаут. Здесь чекаут тоже один
          // (стадия выше), а ячейки получают дерево через git archive.
          steps {
            // Контрактные тесты k8s (tests/test_k8s_pod_security.py,
            // tests/test_k8s_topology.py) рендерят каждый оверлей, а в
            // python:slim нет kubectl — 79 из них годами тихо пропускались,
            // и восемь мутаций манифестов прошли ревью #338. На Fedor kubectl
            // не установлен, а образ registry.k8s.io/kubectl — distroless, без
            // bash для скрипта. Поэтому статический бинарь берётся из
            // запиненного образа (та же версия, что в образе контроллера для
            // стадии Kustomize), рендер идёт на самом узле, а каталог уходит
            // в контейнер через OCTO_K8S_RENDER_DIR. Бинарь — в @tmp, не в
            // воркспейсе: тесты обходят дерево репозитория. Под
            // OCTO_REQUIRE_INTEGRATION=1 без рендера эти тесты падают.
            sh """
              set -eu
              BIN="\$WORKSPACE@tmp/ci-bin"
              rm -rf "\$BIN" .k8s-render
              mkdir -p "\$BIN"
              docker rm -f kubectl-${CI_SLUG} >/dev/null 2>&1 || true
              docker create --name kubectl-${CI_SLUG} ${KUBECTL_IMAGE} >/dev/null
              trap 'docker rm -f kubectl-${CI_SLUG} >/dev/null' EXIT
              docker cp kubectl-${CI_SLUG}:/bin/kubectl "\$BIN/kubectl"
              docker rm -f helm-${CI_SLUG} >/dev/null 2>&1 || true
              docker create --name helm-${CI_SLUG} ${HELM_IMAGE} >/dev/null
              trap 'docker rm -f kubectl-${CI_SLUG} helm-${CI_SLUG} >/dev/null' EXIT
              docker cp helm-${CI_SLUG}:/usr/bin/helm "\$BIN/helm"
              PATH="\$BIN:\$PATH" OCTO_K8S_RENDER_DIR=.k8s-render k8s/scripts/validate-kustomize.sh
            """
            script {
              // Ячейки идут параллельно, каждая в своём каталоге на этом же
              // executor'е. Одна ячейка — это один поток pytest (~1 vCPU) и
              // ~0.6 ГБ с postgres и nats; на 6 vCPU / 15 ГБ Fedor две
              // помещаются с запасом (замер: ~3.5 ГБ занято, 12 свободно). По
              // очереди не уложиться: одна ячейка здесь идёт ~53 минуты, вдвое
              // дольше, чем на маке, и две подряд пробили бы общий таймаут.
              // Каталоги разные, потому что cwd у pytest общий с .coverage и
              // .pytest_cache. Дерево — git archive уже сделанного checkout'а,
              // а не второй клон: одновременные клоны и роняли параллельную
              // матрицу на маке (см. комментарий стадии выше).
              def src = env.WORKSPACE
              def cell = { PY ->
                ws("${src}@py${PY}") {
                  docker.image(PYTHON_IMAGES['3.12']).inside('-u 0:0') {
                    sh 'find . -mindepth 1 -delete'
                  }
                  sh "git -C '${src}' archive HEAD | tar -x && cp -R '${src}/.k8s-render' ."
                  try {
                    // Своя сеть на прогон: postgres и nats резолвятся по alias'ам.
                    // 127.0.0.1 из GitHub Actions тут не работает — у каждого
                    // контейнера свой netns, общего loopback с раннером нет.
                    def net = "shapoclyack-ci-${CI_SLUG}-${PY}"
                    sh "docker network create ${net}"
                    try {
                      // Данные — в tmpfs, не в анонимном томе: withRun снимает
                      // контейнер без -v, и каждый прогон оставлял в Docker-VM том
                      // на ~1.5 ГБ; 33 таких тома и забили диск (DiskFull в
                      // билде feat/org-profile-promoted-scope #1, 2026-09-04). size=
                      // обязателен: без него tmpfs растёт до половины RAM VM и
                      // разросшаяся база уронит OOM-killer'ом что попало вместо
                      // внятной ошибки записи postgres.
                      docker.image(POSTGRES_IMAGE).withRun(
                        "--network ${net} --network-alias pg --tmpfs /var/lib/postgresql/data:size=2g " +
                        "-e POSTGRES_DB=shapoclyack -e POSTGRES_USER=octo -e POSTGRES_PASSWORD=octo-ci-secret"
                      ) { pg ->
                        // NATS требует CMD-аргументов (--jetstream и т.д.) — ровно та
                        // причина, по которой в GHA это был ручной docker run.
                        docker.image(NATS_IMAGE).withRun(
                          "--network ${net} --network-alias nats",
                          "--jetstream --store_dir=/data --http_port=8222"
                        ) { nats ->
                          docker.image(CLICKHOUSE_IMAGE).withRun(
                            "--memory 1g --network ${net} --network-alias ch " +
                            "--tmpfs /var/lib/clickhouse:size=512m --tmpfs /var/log/clickhouse-server:size=64m " +
                            "-e CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT=1 -e CLICKHOUSE_USER=octo " +
                            "-e CLICKHOUSE_PASSWORD=octo-ch-ci-secret -e CLICKHOUSE_DB=shapoclyack"
                          ) { ch ->
                            // --init: docker.inside держит контейнер на `cat` как
                            // PID 1, а cat не подбирает осиротевших детей. Тесты
                            // update-agent.sh убивают группу верификатора, отцепленного
                            // setsid'ом, и ждут, пока она исчезнет (`kill -0 -- -PGID`):
                            // зомби на это отвечают «жив», и скрипт висел до таймаута
                            // теста. На Fedor: без --init 4 failed за 85 с, с ним 4 passed
                            // за 9.5 с. На хосте сенсора их подбирает systemd.
                            docker.image(PYTHON_IMAGES[PY]).inside("--init -u 0:0 --network ${net} ${PIP_CACHE} -v ${src}@tmp/ci-bin/helm:/usr/local/bin/helm:ro") {
                              withEnv([
                                'OCTO_POSTGRES_URL=postgresql+psycopg://octo:octo-ci-secret@pg:5432/shapoclyack',
                                'OCTO_NATS_URL=nats://nats:4222',
                                'OCTO_CLICKHOUSE_URL=http://octo:octo-ch-ci-secret@ch:8123/shapoclyack',
                                // Стримы этого брокера живут минуты и на слое
                                // контейнера, без тома. Продовые дефолты (10 ГБ для
                                // INGEST, 1 ГБ для EVENTS) JetStream резервирует
                                // заранее и отвечает 'insufficient storage resources
                                // available', когда на хосте столько не осталось, —
                                // отчего падал не тот тест, который что-то проверяет.
                                'OCTO_NATS_INGEST_MAX_BYTES=268435456',
                                'OCTO_NATS_EVENTS_MAX_BYTES=134217728',
                                // Отрендерено выше, до контейнера; путь — от корня
                                // репозитория, который смонтирован тем же путём.
                                'OCTO_K8S_RENDER_DIR=.k8s-render',
                                // helm смонтирован выше; без него тесты чарта падают,
                                // а не пропускаются. Свой флаг, не общий
                                // OCTO_REQUIRE_INTEGRATION: тот ставят все ячейки.
                                'OCTO_REQUIRE_HELM=1',
                              ]) {
                                withEnv([
                                  "JUNIT_XML=junit-${PY}.xml",
                                  "COVERAGE_XML=coverage-${PY}.xml",
                                ]) {
                                  // Native packaging fixtures verify tracked sources with real git.
                                  // The pinned python:slim cells do not include that executable.
                                  sh 'apt-get update -qq && apt-get install -y -qq --no-install-recommends git && rm -rf /var/lib/apt/lists/*'
                                  sh 'scripts/ci-jenkins-tests.sh'
                                }
                              }
                            }
                          }
                        }
                      }
                    } finally {
                      sh "docker network rm ${net} || true"
                    }
                  } finally {
                    // В finally ячейки: её падение не должно съедать отчёт,
                    // который уже написан.
                    junit allowEmptyResults: true, testResults: "junit-${PY}.xml"
                    archiveArtifacts artifacts: "coverage-${PY}.xml,junit-${PY}-timings*.jsonl", allowEmptyArchive: true
                  }
                }
              }
              def cells = [:]
              for (PY in ['3.11', '3.12']) {
                def py = PY
                cells["Python ${py}"] = { cell(py) }
              }
              parallel cells
            }
          }
        }

        stage('Web dashboard') {
          steps {
            // npm ci must not unpack node_modules into the workspace: on macOS that
            // is a VirtioFS bind mount, which drops writes silently. Build #25 died
            // in eslint on a 60 KB run of NUL bytes inside
            // node_modules/language-subtag-registry/data/json/registry.json — the
            // hole was page-aligned and the file kept its correct size, so npm saw
            // nothing to report. #24 had passed on that same revision, which is how
            // the same commit produced both a green and a red build.
            //
            // Building on the container's own filesystem avoids the mount entirely.
            // On gaming-amd64 the workspace is a plain local filesystem and the copy
            // is no longer strictly needed; it stays so the stage behaves the same
            // on any node, and it keeps root-owned node_modules out of the
            // workspace.
            //
            // Nothing downstream consumes web-next/out from the workspace: both
            // Dockerfile.allinone and Dockerfile.api run their own npm ci in a
            // web-build stage. This stage is a gate, not a producer.
            script {
              docker.image(NODE_IMAGE).inside('-u 0:0 -v shapoclyack-npm-cache:/root/.npm') {
                sh '''
                  set -eu
                  BUILD_DIR=/tmp/web-next-build
                  rm -rf "$BUILD_DIR"
                  mkdir -p "$BUILD_DIR"
                  cp -R web-next/. "$BUILD_DIR/"
                  rm -rf "$BUILD_DIR/node_modules" "$BUILD_DIR/.next"
                  # Сами шаги (ci/audit/lint/typecheck/test/build) — в scripts/ci-web.sh,
                  # общем с ci.yml; здесь остаётся только копия мимо VirtioFS.
                  scripts/ci-web.sh "$BUILD_DIR"
                '''
              }
            }
          }
        }
      }
    }

    stage('SSH deploy (live sshd)') {
      // tests/test_ssh_deploy_live.py: the deployer's argv handed to a real
      // OpenSSH client against a real sshd. Every other test of
      // agent_deployer.py stubs `ssh`, which is how #272 (an argv the client
      // read as options) lived on main unnoticed. Locally the same thing is
      // tests/e2e/ssh-deploy.sh; here the container is orchestrated from
      // Groovy because a port published on the host's loopback is not
      // reachable from this agent.
      //
      // apt is deliberate and retried: python:3.12-slim has no ssh client,
      // for this early deployer-argv compatibility control. The API and
      // all-in-one security stage separately tests their actual shipped client.
      // Three attempts before a deb.debian.org hiccup fails this control.
      agent any
      steps {
        script {
          def net = "shapoclyack-ssh-${CI_SLUG}"
          sh "docker network create ${net}"
          try {
            docker.image(SSHD_IMAGE).withRun(
              "--network ${net} --network-alias sshd " +
              "-e PASSWORD_ACCESS=true -e USER_NAME=deploy -e USER_PASSWORD=deploy-ci-secret -e PUID=1000 -e PGID=1000"
            ) { sshd ->
              def fingerprint = ''
              for (int i = 0; i < 60 && !fingerprint; i++) {
                fingerprint = sh(
                  script: "docker exec ${sshd.id} ssh-keygen -lf /config/ssh_host_keys/ssh_host_ed25519_key.pub 2>/dev/null | awk '{print \$2}' || true",
                  returnStdout: true
                ).trim()
                if (!fingerprint) { sleep 1 }
              }
              if (!fingerprint) { error 'sshd never wrote its host key' }
              docker.image(PYTHON_IMAGES['3.12']).inside("--network ${net} ${PIP_CACHE}") {
                withEnv([
                  'OCTO_SSHD_TEST_HOST=sshd',
                  'OCTO_SSHD_TEST_PORT=2222',
                  'OCTO_SSHD_TEST_USER=deploy',
                  'OCTO_SSHD_TEST_PASSWORD=deploy-ci-secret',
                  "OCTO_SSHD_TEST_FINGERPRINT=${fingerprint}",
                ]) {
                  sh '''
                    set -eu
                    for i in 1 2 3; do
                      apt-get update -qq && apt-get install -y -qq --no-install-recommends openssh-client && break
                      echo "[ci] apt attempt $i failed; retrying"; sleep 10
                    done
                    ssh -V
                    pip install --quiet --require-hashes --only-binary=:all: -r requirements-dev.lock
                    for i in $(seq 1 60); do
                      python -c "import socket;socket.create_connection(('sshd',2222),1)" 2>/dev/null && break
                      sleep 1
                    done
                    python -m pytest -q tests/test_ssh_deploy_live.py --junitxml=junit-ssh-live.xml
                  '''
                }
              }
            }
          } finally {
            sh "docker network rm ${net} || true"
            junit allowEmptyResults: true, testResults: 'junit-ssh-live.xml'
          }
        }
      }
    }

    stage('Kustomize') {
      agent any
      steps {
        // kubectl стоит в самом образе Jenkins (см. jenkins-local/Dockerfile).
        // Контейнером тут не обойтись: bitnami/kubectl из Docker Hub выпилен
        // ("not found" на 1.31), а registry.k8s.io/kubectl — distroless, в нём
        // нет bash для запуска скрипта.
        sh 'k8s/scripts/validate-kustomize.sh'
        sh 'k8s/scripts/validate-prometheus-rules.sh'
      }
    }

    stage('Image') {
      agent any
      stages {
        stage('Build') {
          steps {
            // GENDEC_READ_TOKEN — приватные релизы GenDec для стадии Pulse.
            // Credential опционален: без него сборка идёт по анонимному пути.
            withCredentials([string(credentialsId: 'GENDEC_READ_TOKEN', variable: 'GH_TOKEN')]) {
              sh """
                set -eu
                set --
                nvd_key=""
                for candidate in "\${NVD_API_KEY_FILE:-}" /run/secrets/nvd_api_key "\${HOME}/.nvd-api-key"; do
                  if [ -n "\$candidate" ] && [ -s "\$candidate" ]; then
                    nvd_key="\$candidate"
                    break
                  fi
                done
                if [ -n "\$nvd_key" ]; then
                  set -- --secret "id=nvd_api_key,src=\$nvd_key"
                fi
                DOCKER_BUILDKIT=1 docker build "\$@" \
                  --secret id=github_token,env=GH_TOKEN \
                  -t ${IMAGE_TAG} .
              """
            }
          }
        }

        stage('Smoke') {
          steps {
            // verify-pulse-image.py --rootfs / сверяет pulse в собранном образе
            // с записью об установке и с пинами внутри того же образа (#340).
            // Это проверка сборки (запись есть, бинарь тот, что установлен из
            // запиненного tarball), а не проверка для заказчика: ему нужен свой
            // checkout тега — docs/release-contract.md.
            sh """
              docker run --rm --cap-add NET_RAW --cap-add NET_ADMIN --entrypoint sh ${IMAGE_TAG} -c '
                set -e
                naabu -version
                dnsx -version
                pulse --version
                python scripts/verify-pulse-image.py --rootfs /
                ! command -v nmap
                python -m compileall scanner
              '
            """
            // Живой naabu с теми флагами, которые собирает код. В pytest naabu
            // подменён, поэтому набор флагов никто не проверял на исполнимость:
            // `-sn` с явными пробами, но без `-wn`, naabu 2.6.1 отказывается
            // запускать ("discovery probes were provided but host discovery is
            // disabled", exit 1), и это поймал только E2E — стадией позже и
            // сообщением про non-zero exit status. Монтируем один файл теста,
            // а не весь tests/: conftest.py тянет api и Postgres, которых в
            // образе нет. pytest монтируется отдельно, чтобы прогон шёл от
            // непривилегированного 'scanner' — ровно как в E2E и в проде, где
            // права даёт только file capability на бинаре.
            // test_pd_flags_live.py — то же для dnsx и nuclei: флаги, которые
            // собирает код (-disable-update-check, -no-interactsh, -config с
            // токеном interactsh), на настоящих бинарях. Сеть не нужна: цель —
            // локальный HTTP-сервер, interactsh-сервер отказывает в соединении.
            // Install only pytest and its Python 3.12 dependencies outside the
            // image under test; production dependencies stay exactly as built.
            script {
              docker.image(PYTHON_IMAGES['3.12']).inside(PIP_CACHE) {
                sh '''
                  set -eu
                  mkdir -p .ci-smoke-pytest
                  awk '/^[^[:space:]#]/ { keep=0 } /^(pytest|iniconfig|packaging|pluggy|pygments)==/ { keep=1 } keep { print }' \
                    requirements-dev.lock > .ci-smoke-pytest/pytest.lock
                  pip install --quiet --no-cache-dir --require-hashes --only-binary=:all: --no-deps \
                    --target .ci-smoke-pytest -r .ci-smoke-pytest/pytest.lock
                '''
              }
            }
            sh """
              docker run --rm --entrypoint python ${IMAGE_TAG} -c 'import importlib.util; assert importlib.util.find_spec("pip") is None; assert importlib.util.find_spec("ensurepip") is None'
              # pytest and native probe fixtures write /tmp as the production
              # scanner user. Keep those small files off the Docker image layer:
              # a full backing disk caused all seven fixtures to fail at mkdir.
              docker run --rm --cap-add NET_RAW --cap-add NET_ADMIN \
                --tmpfs /tmp:rw,nosuid,nodev,noexec,size=128m,mode=1777 \
                -v "\$WORKSPACE/tests/test_naabu_live.py":/app/test_naabu_live.py:ro \
                -v "\$WORKSPACE/tests/test_pd_flags_live.py":/app/test_pd_flags_live.py:ro \
                -v "\$WORKSPACE/.ci-smoke-pytest":/opt/ci-pytest:ro \
                -e PYTHONPATH=/opt/ci-pytest -e PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 \
                -e OCTO_NAABU_LIVE=1 -e OCTO_PD_LIVE=1 --entrypoint sh ${IMAGE_TAG} -c '
                  set -e
                  python -m pytest -p no:cacheprovider test_naabu_live.py test_pd_flags_live.py -q
                '
            """
          }
          post {
            always { sh 'rm -rf "$WORKSPACE/.ci-smoke-pytest"' }
          }
        }

        stage('E2E') {
          steps {
            // TMPDIR обязателен. run.sh делает mktemp -d и монтирует этот путь
            // в docker run, но demon — хостовый: каталог из /tmp контейнера
            // Jenkins на хосте не существует, Docker молча создаёт пустой, и
            // скан падает с FileNotFoundError на scanner/config/default.yaml.
            // Воркспейс смонтирован по одинаковому пути внутри и снаружи,
            // поэтому mktemp внутри него виден обеим сторонам.
            sh """
              set -eu
              mkdir -p "\$WORKSPACE/.e2e-tmp"
              TMPDIR="\$WORKSPACE/.e2e-tmp" bash tests/e2e/run.sh ${IMAGE_TAG}
            """
          }
          post {
            always { sh 'rm -rf "$WORKSPACE/.e2e-tmp" || true' }
          }
        }

        stage('Trivy') {
          steps {
            sh 'rm -f trivy.json'
            // Кэш — docker volume на джобу, не каталог воркспейса. bbolt в
            // Trivy mmap-ит кэш; на virtiofs воркспейса контроллера это
            // SIGBUS (unexpected fault address). Том живёт в диске Docker и
            // не делится между ветками, так что блокировка кэша по-прежнему
            // не сталкивает параллельные сборки. Первая сборка ветки качает
            // базу заново.
            sh """
              set -eu
              cache=\$(printf '%s' "trivy-\${JOB_NAME}" | tr -c 'A-Za-z0-9_.-' '-' | cut -c1-200)
              docker volume create "\$cache" >/dev/null

              # Отчёт — не блокирующий
              docker run --rm -v /var/run/docker.sock:/var/run/docker.sock \
                -v "\$cache":/root/.cache/trivy ${TRIVY_IMAGE} image \
                --format table --severity CRITICAL,HIGH,MEDIUM --exit-code 0 ${IMAGE_TAG}

              # Archive the unfiltered report as structured evidence, including
              # findings for which the distribution has not published a fix.
              docker run --rm -v /var/run/docker.sock:/var/run/docker.sock \
                -v "\$cache":/root/.cache/trivy \
                -v "\$WORKSPACE":/reports ${TRIVY_IMAGE} image \
                --format json --output /reports/trivy.json \
                --severity CRITICAL,HIGH,MEDIUM --exit-code 0 ${IMAGE_TAG}

              # Гейт — падаем на исправимых HIGH и CRITICAL
              docker run --rm -v /var/run/docker.sock:/var/run/docker.sock \
                -v "\$cache":/root/.cache/trivy \
                -v "\$WORKSPACE/.trivyignore.yaml":/.trivyignore.yaml \
                ${TRIVY_IMAGE} image \
                --format table --severity HIGH,CRITICAL --ignore-unfixed \
                --ignorefile /.trivyignore.yaml --exit-code 1 ${IMAGE_TAG}
            """
          }
          post {
            always { archiveArtifacts artifacts: 'trivy.json', allowEmptyArchive: true }
          }
        }

        stage('API and all-in-one security') {
          steps {
            sh 'rm -f trivy-api.json trivy-allinone.json'
            script {
              // These images have API dependencies absent from the scanner.
              // The API image stays: the DAST stage below scans the one this
              // build produced, and pulling a published image would test
              // someone else's bytes. all-in-one is removed here as before.
              for (kind in ['api', 'allinone']) {
                def tag = "${IMAGE_TAG}-${kind}"
                try {
                  withCredentials([string(credentialsId: 'GENDEC_READ_TOKEN', variable: 'GH_TOKEN')]) {
                    sh """
                      set -eu
                      set --
                      nvd_key=""
                      for candidate in "\${NVD_API_KEY_FILE:-}" /run/secrets/nvd_api_key "\${HOME}/.nvd-api-key"; do
                        if [ -n "\$candidate" ] && [ -s "\$candidate" ]; then
                          nvd_key="\$candidate"
                          break
                        fi
                      done
                      if [ -n "\$nvd_key" ]; then
                        set -- --secret "id=nvd_api_key,src=\$nvd_key"
                      fi
                      docker build "\$@" --secret id=github_token,env=GH_TOKEN -f Dockerfile.${kind} -t ${tag} .
                    """
                  }
                  sh """
                    set -eu
                    mkdir -p "\$WORKSPACE/.ssh-client-tmp"
                    TMPDIR="\$WORKSPACE/.ssh-client-tmp" scripts/ci-ssh-client.sh ${tag} ${SSHD_IMAGE}
                  """
                  sh """
                    set -eu
                    cache=\$(printf '%s' "trivy-\${JOB_NAME}" | tr -c 'A-Za-z0-9_.-' '-' | cut -c1-200)
                    docker volume create "\$cache" >/dev/null

                    # Отчёт — не блокирующий
                    docker run --rm -v /var/run/docker.sock:/var/run/docker.sock \
                      -v "\$cache":/root/.cache/trivy ${TRIVY_IMAGE} image \
                      --format table --severity CRITICAL,HIGH,MEDIUM --exit-code 0 ${tag}

                    # Archive the unfiltered report as structured evidence, including
                    # findings for which the distribution has not published a fix.
                    docker run --rm -v /var/run/docker.sock:/var/run/docker.sock \
                      -v "\$cache":/root/.cache/trivy \
                      -v "\$WORKSPACE":/reports ${TRIVY_IMAGE} image \
                      --format json --output /reports/trivy-${kind}.json \
                      --severity CRITICAL,HIGH,MEDIUM --exit-code 0 ${tag}

                    # This client vulnerability must be absent even when a distro
                    # still classifies it as unfixed. Never hide it with ignore-unfixed.
                    if grep -q 'CVE-2026-60002' "\$WORKSPACE/trivy-${kind}.json"; then
                      echo 'Vulnerable OpenSSH client remains in the runtime image' >&2
                      exit 1
                    fi

                    # Гейт — падаем на исправимых HIGH и CRITICAL
                    docker run --rm -v /var/run/docker.sock:/var/run/docker.sock \
                      -v "\$cache":/root/.cache/trivy \
                      -v "\$WORKSPACE/.trivyignore.yaml":/.trivyignore.yaml \
                      ${TRIVY_IMAGE} image \
                      --format table --severity HIGH,CRITICAL --ignore-unfixed \
                      --ignorefile /.trivyignore.yaml --exit-code 1 ${tag}
                  """
                } finally {
                  if (kind != 'api') {
                    sh "docker rmi ${tag} || true"
                  }
                }
              }
            }
          }
          post {
            always { archiveArtifacts artifacts: 'trivy-api.json,trivy-allinone.json', allowEmptyArchive: true }
          }
        }

        stage('DAST (ZAP)') {
          // The control plane only. scripts/ci-dast.sh stands the API image up
          // next to Postgres on an internal network — no default route, so the
          // scan cannot reach the agent's LAN or the internet — and tells the
          // API not to start a scan of its own. The product scans other
          // people's networks; this stage must not become one of those.
          //
          // On purpose after the API image exists and before it is removed.
          // Not on the Linux node: that checkout has no image build, and the
          // daemon cache the build used is this controller's.
          steps {
            sh 'rm -f zap-report.html zap-report.json zap-auth-hook.py'
            sh "scripts/ci-dast.sh ${IMAGE_TAG}-api ${CI_SLUG}"
          }
          post {
            always {
              archiveArtifacts artifacts: 'zap-report.html,zap-report.json', allowEmptyArchive: true
              sh "docker rmi ${IMAGE_TAG}-api || true"
            }
          }
        }

        stage('SBOM') {
          steps {
            sh """
              set -eu
              docker run --rm -v /var/run/docker.sock:/var/run/docker.sock \
                -v "\$WORKSPACE":/w -w /w ${SYFT_IMAGE} \
                ${IMAGE_TAG} -o spdx-json=sbom.spdx.json
            """
            archiveArtifacts artifacts: 'sbom.spdx.json', fingerprint: true
          }
        }

        stage('Load test') {
        // Тяжёлый хвост: 16 контейнеров-мишеней и полный прогон сканера,
        // это самая длинная стадия пайплайна. На ветках она не окупается —
        // сборка ветки нужна, чтобы поймать регресс до мержа, а не чтобы
        // перемерить нагрузку. BRANCH_NAME есть только у multibranch-джобы;
        // у одноветочной 'shapoclyack' он null, поэтому там стадия идёт как
        // раньше.
        when {
          anyOf {
            expression { env.BRANCH_NAME == null }
            branch 'main'
          }
        }
          steps {
            // Порт .github/actions/synthetic-load-test с теми же параметрами,
            // что и в ci.yml: 16 хостов, tests/load/config.yaml, без resume.
            // Шаги build/upload-artifact из composite action не нужны — образ
            // уже собран стадией выше, метрики кладём через archiveArtifacts.
            //
            // TMPDIR — по той же причине, что и в E2E: run.sh делает mktemp -d
            // и монтирует этот путь в docker run на хостовый демон.
            // rm -f метрик: воркспейс между билдами не чистится, и упавший
            // прогон архивировал/гейтил load-metrics.json от прошлого билда
            // (см. #26 — зелёные метрики на ABORTED-сборке).
            sh """
              set -eu
              mkdir -p "\$WORKSPACE/.load-tmp"
              rm -f "\$WORKSPACE/load-metrics.json"
              TMPDIR="\$WORKSPACE/.load-tmp" \
              SCAN_TIMEOUT_SEC=2400 \
              MIN_FRACTION=0.95 \
              METRICS_COPY_TO="\$WORKSPACE/load-metrics.json" \
                bash tests/load/run.sh ${IMAGE_TAG} --hosts 16 --config tests/load/config.yaml
            """
            // Гейт: composite action считал passed в job summary, здесь тот же
            // разбор решает судьбу стадии. python3 есть в образе Jenkins.
            sh '''
              set -eu
              python3 - "$WORKSPACE/load-metrics.json" <<'PY'
import json, sys
from pathlib import Path

path = Path(sys.argv[1])
if not path.is_file():
    sys.exit(f"[load] метрик нет: {path}")

d = json.loads(path.read_text(encoding="utf-8"))
rows = [
    ("targets", d.get("target_count", d.get("host_count"))),
    ("alive hosts", d.get("alive_hosts")),
    ("open :80", d.get("open_port_matches")),
    ("nmap services", d.get("nmap_open_services")),
    ("duration, s", d.get("duration_sec")),
    ("peak RSS, MiB", d.get("peak_rss_mb")),
]
for name, value in rows:
    print(f"  {name:>16}: {value if value is not None else 'n/a'}")

for item in d.get("failures") or []:
    print(f"  FAIL: {item}")

if not d.get("passed"):
    sys.exit("[load] harness сообщил passed=false")
print("[load] passed")
PY
            '''
          }
          post {
            always {
              archiveArtifacts artifacts: 'load-metrics.json', allowEmptyArchive: true
              sh 'rm -rf "$WORKSPACE/.load-tmp" || true'
            }
          }
        }
      }
      post {
        always {
          // Тег уникален на сборку, поэтому образы копились бы на диске —
          // раньше их перезаписывал следующий билд под тем же именем.
          sh "docker rmi -f ${IMAGE_TAG} ${IMAGE_TAG}-api || true"
        }
      }
    }
  }
}
