# Shapoclyack

Self-hosted платформа обнаружения внешней поверхности атаки и управления уязвимостями по риску (EASM · CAASM · RBVM).

[English](README.md) · [Установка](#выберите-установку) · [Для CISO](#для-ciso) · [Для инженера ИБ](#для-инженера-иб) · [Wiki](docs/wiki/README.md) · [Документация](docs/README.md) · [Roadmap](ROADMAP.md) · [История изменений](CHANGELOG.md)

Находка привязана к устойчивому активу, а не к временному IP. Закрытый тикет не доказывает исправление: повторно смотрят детекторы, которые нашли проблему. Область сканирования явная и fail-closed. Свежая установка не сканирует, пока администратор тенанта её не утвердит.

> Страницы описывают `main` (`0132a9ce`, после PR #705). Готовится [`shapoclyack-0.52-1209`](docs/releases/0.52-1209.md) от 2026-12-09: Pulse переходит на подписанный `v1.6.1` (bump версии и NOTICE относительно `v1.6.0`; находки из-за бинарника не должны поехать), голова схемы `0108_product_licenses`, новых миграций с `0.51-1129` нет. Образы этого тега ещё не опубликованы. Последняя опубликованная установка — [`shapoclyack-0.51-1129`](https://github.com/onixus/Shapoclyack/releases/tag/shapoclyack-0.51-1129) с Pulse `v1.6.0`. Перед установкой читайте [заметки к релизу](docs/releases/0.52-1209.md).

## Выберите установку

| Задача | Куда идти | Что уже должно быть |
|---|---|---|
| Один Linux-сервер, без сборки | [Установка на сервер](docs/server-install.ru.md) | Linux amd64/arm64, Python 3.9+, Docker Engine, Compose v2, HTTPS reverse proxy |
| Локальный стенд со сборкой | [Getting started](docs/getting-started.md) | Docker, kind, kubectl, OpenSSL, от 4 ГБ свободной RAM, доступ к релизам Pulse `v1.6.1` |
| Кластер | [Kubernetes](k8s/README.md), [Helm](docs/helm.md) | Кластер, registry, секреты и хранилище выбранного профиля |

Сканируйте только разрешённую инфраструктуру.

**Сенсор** и **агент** — разные узлы. Сенсор (`agent/worker.py`, ресурс API `agents`, `agent_kind = scanner`) забирает задания сканирования. Агент Lariska (`agent_kind = endpoint`) только сдаёт инвентаризацию хоста и задания не получает.

### Один Linux-сервер

На сервер копируется один файл `scripts/install-server.py`. Клон репозитория не нужен.

```bash
sudo python3 scripts/install-server.py prepare --url https://scan.example.test
# Проверьте /opt/shapoclyack/compose.json, затем:
sudo python3 scripts/install-server.py start
```

`prepare` пишет конфигурацию и секреты и не требует Docker. `start` скачивает образы по digest, делает дамп PostgreSQL, выполняет миграции и ждёт `/readyz`. На это время API остановлен. TLS, начальный пароль `admin`, резервные копии и обновление — в [руководстве по установке](docs/server-install.ru.md). `install` делает prepare и start одним шагом.

Обновление уже созданного каталога — это не повторный `install --image`. Повторный `install` отказывается перезаписывать каталог. Сохраните `compose.json`, замените только `services.api.image` на `tag@sha256:<digest>` и выполните `start`. Берите [индексы 0.51-1129](docs/releases/0.51-1129.md). Голый тег может сдвинуться. `latest` установщик не принимает.

### Локальный стенд

```bash
git clone https://github.com/onixus/Shapoclyack.git
cd Shapoclyack
scripts/dev-up.sh
curl --fail --cacert .dev-tls/ca.crt https://127.0.0.1:8080/api/health
```

Добавьте `.dev-tls/ca.crt` в доверенные и откройте **https://127.0.0.1:8080**. Используйте `127.0.0.1`, не `localhost`. Учётные записи стенда, утверждение области и первый скан — в [Getting started](docs/getting-started.md). Удаление: `scripts/dev-down.sh`.

## Для CISO

Платформа отвечает на четыре управленческих вопроса. Она не заменяет комитет по рискам, а сопоставление с контролем — это не сертификат.

| Вопрос | Где смотреть | Что считается ответом |
|---|---|---|
| Что открыто и у кого владелец? | Главная `/`, активы | История живёт на активе, а не на IP. Актив без `owner_email` — пробел управления, а не «чистый» реестр. |
| Что уже эксплуатируют? | `/threats` (вкладка внутри «Уязвимости») | CISA KEV, EPSS и идентификаторы БДУ ФСТЭК стоят рядом с наблюдаемой находкой. Запись БДУ без CVE находку не создаёт. |
| Исправление сделано или закрыт только тикет? | `/adoption`, `/campaigns` | `machine_verified = true` — каждый обнаруживший детектор посмотрел снова. `endpoint_unreachable` закрывает порт с этой точки наблюдения и оставляет `machine_verified = false`. |
| Что показать аудитору? | `/reports`, `/compliance` | Фабрика строит `executive`, `technical` и `compliance`. Подписанный пакет доказательств — отдельная выгрузка, не четвёртый вид отчёта. |

Что фабрика отчётов реально покрывает: приказы ФСТЭК № 117 (ГИС), № 21 (ИСПДн) и № 239 (КИИ), технические наблюдения по 187-ФЗ со ссылкой на меры приказов № 235 и № 239, ГОСТ Р 57580.1-2017. Приказов № 17 и № 31 и отдельного отчёта NIST CSF 2.0 / SP 800-53 в каталоге нет. [Дорожная карта сертификации ФСТЭК](docs/fstec-certification.ru.md) — план закрытия разрывов, не свидетельство.

Ролевые сценарии, регламент и план на 12 недель — в [вики](docs/wiki/README.md). Для этой роли начните со [сценариев CISO](docs/wiki/scenarios-ciso.md).

## Для инженера ИБ

| Задача | Руководство |
|---|---|
| Утвердить область, запустить скан, прочитать прогон | [Getting started](docs/getting-started.md), [эксплуатация](docs/operations.md) |
| Триаж, SLA, верификация, принятие риска | [Жизненный цикл](docs/vulnerability-lifecycle.md) |
| Собрать одну проблему и вести исправление по флоту | [Проблемы и кампании](docs/remediation-campaigns.md) |
| Пробы Pulse, плагины Rhai, границы доказательства | [Бэкенд Pulse](docs/pulse-backend.md) |
| Пакеты, бэкпорты, MSRC | [Сопоставление ПО и CVE](docs/software-cve-matching.md) |
| Вероятность и ущерб как отдельные оси | [Модель риска](docs/risk-scoring.md) |
| Тенанты, RBAC, MFA, OIDC, SAML SLO, SCIM, токены | [API и RBAC](docs/api-and-rbac.md) |
| Выносной сенсор (не Lariska) | [Установка сенсора](docs/operations.md#sensor-installation-and-upgrade) |
| AI-оператор и read-only MCP | [Оператор](docs/local-operator.md), [провайдеры](docs/local-operator-providers.md), [MCP](docs/mcp.md) |
| Маршруты и темы консоли | [Web UI](docs/ui.md) |

Ежедневные экраны: **Сканирование → Внешний / Внутренний** (`/scans/external`, `/scans/internal`), **Уязвимости** (проблемы, кампании и KEV — вкладки, не отдельные приложения), **Отчёты**, **Результаты программы** (`/adoption`). Пошагово по-русски — в [сценариях инженера](docs/wiki/scenarios-security-engineer.md).

Коротко про замкнутый цикл:

```mermaid
flowchart LR
    A["Обнаружение<br/>разрешённый скан"] --> B["Учёт<br/>находка + владелец + SLA"]
    B --> C["Устранение"]
    C --> D["Проверка<br/>те же детекторы, та же точка"]
    D -->|все посмотрели,<br/>не наблюдают| E["CLOSED<br/>machine_verified = true"]
    D -->|наблюдают снова| F["FIXING"]
    D -->|не смогли увидеть| G["FIXING<br/>inconclusive"]
    D -->|порт закрыт<br/>с этой точки| H["CLOSED<br/>endpoint_unreachable<br/>machine_verified = false"]
```

Плагины, оверлей БДУ и лимиты L2-таблицы соседей в образ не входят. Загружайте их, только если функция нужна, и фиксируйте ref плагинов на проверенный коммит:

```bash
PULSE_PLUGINS_REF=<тег-или-полный-коммит> \
PULSE_PLUGINS_COMMIT=<40-символьный коммит, на который указывает ref> \
  ./scripts/fetch-pulse-plugins.sh
python3 scripts/fetch-bdu-threats.py
sudo ./scripts/neigh-table-limits.sh
```

## Что входит в 0.52-1209

| Образ | Содержимое |
|---|---|
| `ghcr.io/onixus/shapoclyack-aio` | API, Web UI и сканер |
| `ghcr.io/onixus/shapoclyack-api` | API и Web UI |
| `ghcr.io/onixus/shapoclyack-scanner` | Сканер и среда сенсора (`python -m agent`) |

Все три публикуются для `linux/amd64` и `linux/arm64`. В образах этого дерева — подписанный Pulse `v1.6.1`, бинарников Nmap и скриптов NSE нет. Опубликованные образы `0.51-1129` по-прежнему несут `v1.6.0`. Профиль с бэкендом Nmap или `nmap_timing` отклоняется при загрузке. Последний релиз с тегом `-nmap` — `0.47-1009-rc1`. Подробности: [отказ от Nmap](docs/nmap-migration.md).

`shapoclyack-screenshot-worker` — четвёртый образ, тот же тег, без `:latest`. В установку по умолчанию он **не входит**. Снимки страниц оставляйте выключенными, пока модуль явно не включён и не задан `SCREENSHOT_WORKER_URL`. См. [заметки к релизу](docs/releases/0.52-1209.md).

Дайджестов `0.52-1209` ещё нет. Пока `shapoclyack-publish` их не запишет, пины установщика и манифестов остаются на [0.51-1129](docs/releases/0.51-1129.md). Контрольные суммы Pulse `v1.6.1` лежат в `scripts/pulse-pinned.sha256`. Проверка артефактов: [контракт релиза](docs/release-contract.md). Предыдущий опубликованный релиз: [0.51-1129](https://github.com/onixus/Shapoclyack/releases/tag/shapoclyack-0.51-1129) ([заметки](docs/releases/0.51-1129.md)). История: [CHANGELOG](CHANGELOG.md).

Два ограничения из заметок 0.51, чтобы их не планировали как факт:

- «10 тысяч хостов в час» — модель, не замер установленного флота.
- Pulse в 0.52 не менялся. Нельзя смешать сканер 0.52 с более старым Pulse и образы 0.51 с другим бинарём. Откат — предыдущий релиз целиком.

## Разработка

Python 3.11 или 3.12, Node.js 26+. Зависимости и прогон с PostgreSQL/NATS — в [руководстве разработчика](docs/development.md). Карта каталогов — в [английской версии](README.md#repository-layout).

```bash
scripts/ci-lint.sh
python -m pytest tests/test_server_installer.py tests/test_agent_install_pins.py -q
```

Это проверки установщиков. Они не доказывают, что стенд поднялся.

Исходники вики, включая `_Sidebar.md`, ревьюятся в этом репозитории. Локальный просмотр GitHub Wiki без публикации:

```bash
scripts/publish-wiki.sh --output /tmp/shapoclyack-wiki
```

Правила сборки и публикации: [сопровождение документации](docs/documentation-maintenance.md).

## Лицензия и безопасность

[Apache 2.0](LICENSE). Раскрытие уязвимостей и поддерживаемые версии: [политика безопасности](.github/SECURITY.md). Зависимости: [сторонние лицензии](docs/third-party.md).
