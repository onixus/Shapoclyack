"""Control catalogues: PCI DSS 4.0, CIS Controls v8, ISO/IEC 27001:2022, and
the Russian regulators — FSTEC orders 117 (state information systems), 21
(personal data) and 239 (critical information infrastructure), and
GOST R 57580.1-2017 (financial organisations, Bank of Russia).

**What this is, and what it is not.** These catalogues map the evidence this
platform actually produces — network findings, tracked remediation, asset
context, endpoint inventory — onto the controls of each framework. That
covers the technical-vulnerability part of each framework and nothing else: a
policy control, a training record or a supplier review cannot be observed by a
scanner, and a status invented for one would be a false attestation on an audit
artifact. Controls this platform cannot speak to are therefore *absent from the
catalogue* rather than present and passing.

For the same reason a control with no observable evidence in a given tenant
reports ``not_assessed`` and is excluded from the coverage score, instead of
counting as a pass. An empty estate would otherwise score 100%.

Each control names the ``signals`` (see ``signals.py``) that constitute a
failure and a ``severity_floor`` below which a finding is evidence but not a
failure — PCI's patching requirement is written about critical and high
vulnerabilities, and a control that failed on an informational banner would be
red in every tenant forever and therefore read by nobody.

Control identifiers and titles are quoted for identification. They are
references, not reproductions of the standards' text. Where the regulator has
a measure code an auditor looks up — «АНЗ.1», not a translation of it — that
code is ``control_id``. Where the catalogue had to invent a label (order 117's
paragraph shorthand, the split «КУ-сроки», every ``КИИ.*`` on 187-ФЗ), the
label stays the stable ``control_id`` and ``citation`` is the paragraph or
measure the observation actually refers to. A report prints ``citation``.

**The Russian catalogues and the regulator's clock.** FSTEC's vulnerability
management guidance of 17 May 2023 sets remediation windows by criticality
level (24 hours, 7 days, 4 weeks, 4 months), and the 2026 methodological
document under order 117 defers to the same. Those windows are a fact about
the regulator, not about the tenant, so the Russian controls written about
"оперативное устранение" use ``overdue_fstec_window`` — computed from the
regulator's figures — rather than ``overdue_remediation``, which is the
tenant's own SLA. A tenant that set itself 30 days for a critical finding is
inside its SLA and outside the regulator's window, and an audit page has to
say the second thing. The platform's CVSS-derived severity stands in for the
guidance's own criticality level, which is assigned by a separate FSTEC
method; the scope notes say so.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from api.services.compliance import signals as sig

# Data a control needs before it can be assessed at all.
SOURCE_FINDINGS = "findings"
SOURCE_ASSETS = "assets"
SOURCE_ENDPOINT_INVENTORY = "endpoint_inventory"


@dataclass(frozen=True)
class Control:
    control_id: str
    title: str
    # Any *one* of these signals, on evidence at or above ``severity_floor``,
    # fails the control.
    signals: tuple[str, ...] = ()
    # Conjunctions: every signal in a group must be present **on the same piece
    # of evidence**. Several controls are written about a combination rather
    # than a symptom — "an administrative service *reachable from an untrusted
    # network*" is not "an administrative service" — and folding those into
    # ``signals`` would fail PCI 1.2.1, CIS 4.6 and ISO A.8.20 in every estate
    # that runs SSH on an internal host, which is every estate. It would also
    # make PCI 11.3.2 (external scans) an exact duplicate of 11.3.1 (internal).
    combinations: tuple[tuple[str, ...], ...] = ()
    requires: tuple[str, ...] = (SOURCE_FINDINGS,)
    severity_floor: str = "low"
    # Why this platform's evidence is relevant to this control — shown in the
    # console and in the compliance report, so a reader can judge the mapping
    # rather than trust it.
    rationale: str = ""
    # Normative point this observation refers to, when ``control_id`` is a
    # catalogue label rather than a code in the document. Empty means
    # ``control_id`` is already that code. Reports print this, not the label.
    citation: str = ""
    # Optional free-text override for the failed-state remediation. Empty means
    # the shared per-signal map (``SIGNAL_RECOMMENDATIONS``) supplies the text,
    # so a custom catalogue gets a recommendation without importing one.
    recommendation: str = ""

    def __post_init__(self) -> None:
        unknown = sorted(set(self.all_signals) - set(sig.SIGNALS))
        if unknown:
            raise ValueError(f"{self.control_id}: unknown signals {unknown}")
        if not self.signals and not self.combinations:
            raise ValueError(f"{self.control_id}: a control with no signals cannot be assessed")
        for group in self.combinations:
            if len(group) < 2:
                raise ValueError(
                    f"{self.control_id}: a one-signal combination is a plain signal"
                )

    @property
    def all_signals(self) -> tuple[str, ...]:
        """Every signal this control can be failed by, in any position."""

        seen: list[str] = list(self.signals)
        for group in self.combinations:
            seen.extend(name for name in group if name not in seen)
        return tuple(seen)

    def matched_by(self, raised: set[str]) -> bool:
        """Whether one piece of evidence's signals fail this control."""

        if raised & set(self.signals):
            return True
        return any(set(group) <= raised for group in self.combinations)


@dataclass(frozen=True)
class Framework:
    framework_id: str
    name: str
    version: str
    # What the catalogue deliberately leaves out, shown next to the score so
    # "82% of PCI DSS" is never read as "82% compliant".
    scope_note: str
    controls: tuple[Control, ...] = field(default_factory=tuple)

    def control(self, control_id: str) -> Control | None:
        for entry in self.controls:
            if entry.control_id == control_id:
                return entry
        return None


_PCI_DSS_4_0 = Framework(
    framework_id="pci-dss-4.0",
    name="PCI DSS",
    version="4.0",
    scope_note=(
        "Covers the requirements a vulnerability-management platform can produce evidence "
        "for. Cardholder-data scoping, segmentation testing, policy and personnel "
        "requirements are out of scope and are not represented here."
    ),
    controls=(
        Control(
            control_id="1.2.1",
            title="Network security controls restrict traffic to that which is necessary",
            combinations=((sig.EXPOSED_ADMIN_SERVICE, sig.INTERNET_EXPOSED),),
            rationale=(
                "An administrative or database service observed on an internet-facing "
                "asset is traffic the ruleset permits and the requirement does not."
            ),
        ),
        Control(
            control_id="2.2.4",
            title="Only necessary services, protocols and daemons are enabled",
            signals=(sig.INSECURE_PROTOCOL, sig.MISCONFIGURATION),
            rationale="Cleartext and deprecated services observed on in-scope assets.",
        ),
        Control(
            control_id="2.2.7",
            title="Non-console administrative access is encrypted",
            signals=(sig.INSECURE_PROTOCOL,),
            rationale="Telnet, unencrypted management and legacy SMB observed on the estate.",
        ),
        Control(
            control_id="4.2.1",
            title="Strong cryptography protects cardholder data in transit",
            signals=(sig.WEAK_CRYPTOGRAPHY,),
            rationale="Deprecated TLS versions, weak ciphers and invalid certificates.",
        ),
        Control(
            control_id="6.3.3",
            title="Security patches are installed within the defined window",
            signals=(sig.OVERDUE_REMEDIATION,),
            severity_floor="high",
            rationale=(
                "A critical or high finding past the SLA deadline the tenant set is the "
                "same statement this requirement makes about a patch window."
            ),
        ),
        Control(
            control_id="6.4.1",
            title="Public-facing web applications are protected against known attacks",
            signals=(sig.INTERNET_EXPOSED,),
            severity_floor="high",
            rationale="Critical or high findings on services observed as internet-facing.",
        ),
        Control(
            control_id="8.3.1",
            title="Access is authenticated with strong authentication factors",
            signals=(sig.WEAK_CREDENTIALS,),
            rationale="Default, anonymous or absent authentication observed on a service.",
        ),
        Control(
            control_id="11.3.1",
            title="Internal vulnerability scans are performed and high-risk findings resolved",
            signals=(sig.UNPATCHED_CVE,),
            severity_floor="high",
            rationale=(
                "Open critical and high CVEs on the estate. The requirement is resolution, "
                "not the existence of a scan."
            ),
        ),
        Control(
            control_id="11.3.2",
            title="External vulnerability scans are performed and findings resolved",
            combinations=((sig.INTERNET_EXPOSED, sig.UNPATCHED_CVE),),
            severity_floor="high",
            rationale=(
                "Open critical and high CVEs on services observed as internet-facing. "
                "The conjunction is what keeps this from restating 11.3.1: an internal "
                "CVE is not evidence about external scanning."
            ),
        ),
        Control(
            control_id="12.5.1",
            title="An inventory of in-scope system components is maintained",
            signals=(sig.STALE_ASSET, sig.UNCLASSIFIED_ASSET),
            requires=(SOURCE_ASSETS,),
            rationale=(
                "Assets with no environment or data classification, or not observed by a "
                "recent scan, are not an inventory that can be said to be maintained."
            ),
        ),
    ),
)


_CIS_V8 = Framework(
    framework_id="cis-controls-v8",
    name="CIS Controls",
    version="8",
    scope_note=(
        "Safeguards in IG1–IG2 that this platform observes. Data recovery, security "
        "awareness, incident response and penetration-testing safeguards are out of scope."
    ),
    controls=(
        Control(
            control_id="1.1",
            title="Establish and maintain a detailed enterprise asset inventory",
            signals=(sig.STALE_ASSET,),
            requires=(SOURCE_ASSETS,),
            rationale="Assets no longer observed by scans but still carried in the registry.",
        ),
        Control(
            control_id="2.1",
            title="Establish and maintain a software inventory",
            signals=(sig.UNASSESSABLE_SOFTWARE,),
            requires=(SOURCE_ENDPOINT_INVENTORY,),
            rationale=(
                "Installed packages the matcher could not resolve to an ecosystem are "
                "inventory entries that cannot be assessed."
            ),
        ),
        Control(
            control_id="3.10",
            title="Encrypt sensitive data in transit",
            signals=(sig.WEAK_CRYPTOGRAPHY, sig.INSECURE_PROTOCOL),
            rationale="Weak TLS and cleartext protocols observed on the estate.",
        ),
        Control(
            control_id="4.1",
            title="Establish and maintain a secure configuration process",
            signals=(sig.MISCONFIGURATION,),
            rationale="Insecure configuration observed on live services.",
        ),
        Control(
            control_id="4.6",
            title="Securely manage enterprise assets and software",
            combinations=((sig.EXPOSED_ADMIN_SERVICE, sig.INTERNET_EXPOSED),),
            rationale="Management interfaces reachable from an untrusted network.",
        ),
        Control(
            control_id="5.2",
            title="Use unique passwords",
            signals=(sig.WEAK_CREDENTIALS,),
            rationale="Default or shared credentials accepted by an observed service.",
        ),
        Control(
            control_id="7.1",
            title="Establish and maintain a vulnerability management process",
            signals=(sig.UNPATCHED_CVE,),
            rationale="Open CVEs tracked against assets in this tenant.",
        ),
        Control(
            control_id="7.3",
            title="Perform automated operating system patch management",
            signals=(sig.OVERDUE_REMEDIATION,),
            severity_floor="medium",
            rationale="Findings past their remediation deadline.",
        ),
        Control(
            control_id="7.7",
            title="Remediate detected vulnerabilities",
            signals=(sig.KNOWN_EXPLOITED,),
            rationale=(
                "Vulnerabilities on the CISA KEV catalogue that are still open. Remediation "
                "priority is the safeguard's own wording."
            ),
        ),
        Control(
            control_id="12.2",
            title="Establish and maintain a secure network architecture",
            signals=(sig.INSECURE_PROTOCOL,),
            combinations=((sig.EXPOSED_ADMIN_SERVICE, sig.INTERNET_EXPOSED),),
            rationale=(
                "Legacy protocols anywhere on the network, and administrative services "
                "reachable from an untrusted one. An internal management port on its own "
                "is architecture, not a defect."
            ),
        ),
        Control(
            control_id="13.1",
            title="Centralize security event alerting",
            signals=(sig.UNOWNED_ASSET,),
            requires=(SOURCE_ASSETS,),
            rationale=(
                "An alert with no owner to route to is not centralised alerting; assets "
                "without an accountable owner are where that breaks."
            ),
        ),
    ),
)


_ISO_27001_2022 = Framework(
    framework_id="iso-27001-2022",
    name="ISO/IEC 27001",
    version="2022",
    scope_note=(
        "Annex A controls in the technological theme that this platform observes. "
        "Organizational, people and physical controls (A.5, A.6, A.7) are out of scope "
        "and are not represented here."
    ),
    controls=(
        Control(
            control_id="A.5.9",
            title="Inventory of information and other associated assets",
            signals=(sig.STALE_ASSET, sig.UNCLASSIFIED_ASSET),
            requires=(SOURCE_ASSETS,),
            rationale="Assets carried without classification or recent observation.",
        ),
        Control(
            control_id="A.5.10",
            title="Acceptable use of information and other associated assets",
            signals=(sig.UNOWNED_ASSET,),
            requires=(SOURCE_ASSETS,),
            rationale="Assets with no accountable owner.",
        ),
        Control(
            control_id="A.8.5",
            title="Secure authentication",
            signals=(sig.WEAK_CREDENTIALS,),
            rationale="Services accepting default, anonymous or absent authentication.",
        ),
        Control(
            control_id="A.8.8",
            title="Management of technical vulnerabilities",
            signals=(sig.UNPATCHED_CVE, sig.OVERDUE_REMEDIATION),
            rationale="Open CVEs and findings past their remediation deadline.",
        ),
        Control(
            control_id="A.8.9",
            title="Configuration management",
            signals=(sig.MISCONFIGURATION,),
            rationale="Insecure configuration observed on live services.",
        ),
        Control(
            control_id="A.8.19",
            title="Installation of software on operational systems",
            signals=(sig.UNASSESSABLE_SOFTWARE,),
            requires=(SOURCE_ENDPOINT_INVENTORY,),
            rationale="Installed software that the advisory matcher could not assess.",
        ),
        Control(
            control_id="A.8.20",
            title="Networks security",
            combinations=((sig.EXPOSED_ADMIN_SERVICE, sig.INTERNET_EXPOSED),),
            rationale="Administrative services reachable from an untrusted network.",
        ),
        Control(
            control_id="A.8.21",
            title="Security of network services",
            signals=(sig.INSECURE_PROTOCOL,),
            rationale="Cleartext and deprecated network services observed.",
        ),
        Control(
            control_id="A.8.23",
            title="Web filtering",
            signals=(sig.INFORMATION_DISCLOSURE,),
            rationale="Web services disclosing version, configuration or diagnostic detail.",
        ),
        Control(
            control_id="A.8.24",
            title="Use of cryptography",
            signals=(sig.WEAK_CRYPTOGRAPHY,),
            rationale="Deprecated TLS, weak ciphers and invalid certificates.",
        ),
    ),
)


# ---------------------------------------------------------------------------
# Russian regulators
# ---------------------------------------------------------------------------

# Every exposure-shaped control below pairs the observation with the
# exposure, for the reason given on PCI 1.2.1: «управление информационными
# потоками» is not failed by an internal SSH port.
_ADMIN_FROM_UNTRUSTED = (sig.EXPOSED_ADMIN_SERVICE, sig.INTERNET_EXPOSED)
_CLEARTEXT_FROM_UNTRUSTED = (sig.INSECURE_PROTOCOL, sig.INTERNET_EXPOSED)
_WEAK_AUTH_FROM_UNTRUSTED = (sig.WEAK_CREDENTIALS, sig.INTERNET_EXPOSED)


_FSTEC_117 = Framework(
    framework_id="fstec-117",
    name="ФСТЭК № 117 (ГИС)",
    version="2025",
    scope_note=(
        "Приказ ФСТЭК России от 11.04.2025 № 117 (в силе с 01.03.2026, заменил приказ "
        "№ 17) и методический документ «Состав и содержание мероприятий и мер по защите "
        "информации, содержащейся в информационных системах» от 12.04.2026. В каталоге — "
        "мероприятия и меры, по которым у платформы есть наблюдаемые свидетельства: "
        "управление уязвимостями и обновлениями, контроль конфигураций, сегментация, "
        "защита каналов, аутентификация. Классы защищённости, моделирование угроз, "
        "документирование, ГосСОПКА, физическая защита и организационные мероприятия "
        "не представлены. Уровень опасности уязвимости по методике ФСТЭК заменён "
        "серьёзностью находки по CVSS. Шифры КК, КУ, КО, ОД, ПК и КУ-сроки — "
        "обозначения этого каталога для пунктов приказа, а не коды мер из "
        "приложения; КУ-сроки в документе нет. В отчёте стоит пункт приказа."
    ),
    controls=(
        Control(
            control_id="КК",
            citation="п. 3.2 № 117",
            title="Контроль конфигураций информационных систем (п. 3.2)",
            signals=(sig.MISCONFIGURATION,),
            rationale=(
                "На наблюдаемых сервисах есть небезопасная настройка. Это отступление от эталона конфигурации, которого требует мера."
            ),
        ),
        Control(
            control_id="КК-протоколы",
            citation="п. 3.2 № 117",
            title="Запрещённые и устаревшие протоколы на наблюдаемых сервисах (п. 3.2)",
            signals=(sig.INSECURE_PROTOCOL,),
            rationale=(
                "На наблюдаемых сервисах есть открытый или устаревший протокол. Это отступление от эталона конфигурации, которого требует мера."
            ),
        ),
        Control(
            control_id="КУ",
            citation="п. 3.3 № 117",
            title="Управление уязвимостями (п. 3.3)",
            signals=(sig.UNPATCHED_CVE,),
            severity_floor="high",
            rationale=(
                "Открыты критичные и высокие CVE. Мера требует не только найти уязвимость, но и устранить её. Сроки смотрит отдельный пункт КУ-сроки. Та же оценка, что у АНЗ.1 приказа № 21 и АУД.2 приказа № 239."
            ),
        ),
        Control(
            control_id="КУ-эксплуатация",
            citation="п. 3.3 № 117",
            title="Устранение известных эксплуатируемых уязвимостей (п. 3.3)",
            signals=(sig.KNOWN_EXPLOITED,),
            severity_floor="high",
            rationale=(
                "Находка есть в каталоге известной эксплуатации (CISA KEV) и всё ещё открыта. Устранение по этой мере не сделано."
            ),
        ),
        Control(
            control_id="КУ-сроки",
            citation="п. 3.3 № 117",
            title="Сроки устранения уязвимостей по уровню критичности (п. 3.3)",
            signals=(sig.OVERDUE_FSTEC_WINDOW,),
            rationale=(
                "Находка открыта дольше окна ФСТЭК для её серьёзности: 24 часа для критичной, 7 суток для высокой, 4 недели для средней, 4 месяца для низкой. Считаются часы регулятора, не срок организации."
            ),
        ),
        Control(
            control_id="КО",
            citation="п. 3.4 № 117",
            title="Управление обновлениями (п. 3.4)",
            signals=(sig.OVERDUE_REMEDIATION,),
            rationale=(
                "Находка просрочена по сроку, который задала сама организация. Мера оставляет окно обновления внутреннему регламенту — это политика сроков тенанта."
            ),
        ),
        Control(
            control_id="ОД",
            citation="п. 3.5 № 117",
            title="Защита информации ограниченного доступа (п. 3.5)",
            signals=(sig.UNCLASSIFIED_ASSET,),
            requires=(SOURCE_ASSETS,),
            rationale=(
                "Мера начинается с перечня сведений ограниченного доступа и систем, где они есть. У актива нет ни среды, ни класса данных: его нельзя ни включить в перечень, ни обоснованно исключить."
            ),
        ),
        Control(
            control_id="ПК",
            citation="п. 3.19 № 117",
            title="Периодический контроль уровня защищённости (п. 3.19)",
            signals=(sig.STALE_ASSET,),
            requires=(SOURCE_ASSETS,),
            rationale=(
                "Актив есть в реестре, но недавний прогон его не видел. Периодический контроль по этой мере его не покрывает."
            ),
        ),
        Control(
            control_id="ИАФ.3",
            title="Аутентификация пользователей",
            signals=(sig.WEAK_CREDENTIALS,),
            rationale="Сервис принимает учётные данные по умолчанию, анонимный или беспарольный вход.",
        ),
        Control(
            control_id="МСЭ.3",
            title="Контроль сетевого доступа и фильтрация трафика",
            combinations=(_ADMIN_FROM_UNTRUSTED, _CLEARTEXT_FROM_UNTRUSTED),
            rationale=(
                "Административный или открытый сервис наблюдался как доступный из интернета. Фильтр границы такой трафик пропускает, мера — нет."
            ),
        ),
        Control(
            control_id="МСЭ.4",
            title="Маскирование системы",
            signals=(sig.INFORMATION_DISCLOSURE,),
            rationale=(
                "На сервисе видны версия, баннер или диагностическая страница. Мера требует скрыть это от внешнего наблюдателя."
            ),
        ),
        Control(
            control_id="ЗКС.1",
            title="Защита данных при передаче по каналам связи",
            signals=(sig.WEAK_CRYPTOGRAPHY,),
            rationale=(
            "На сервисе устаревший TLS, слабый шифр или сертификат, который сканер пометил недействительным."
            ),
        ),
        Control(
            control_id="ЗКС.1-протокол",
            title="Открытые и устаревшие протоколы при передаче данных по каналам связи",
            signals=(sig.INSECURE_PROTOCOL,),
            rationale="На сервисе открытый или устаревший протокол.",
        ),
        Control(
            control_id="ЗКУ.2",
            title="Обеспечение целостности программного обеспечения конечных устройств",
            signals=(sig.UNASSESSABLE_SOFTWARE,),
            requires=(SOURCE_ENDPOINT_INVENTORY,),
            rationale=(
                "Сопоставитель не смог оценить установленные пакеты. По составу ПО конечной точки нельзя подтвердить целостность."
            ),
        ),
    ),
)


_FSTEC_21 = Framework(
    framework_id="fstec-21",
    name="ФСТЭК № 21 (ИСПДн)",
    version="2013",
    scope_note=(
        "Приказ ФСТЭК России от 18.02.2013 № 21 — состав мер по обеспечению безопасности "
        "персональных данных (152-ФЗ). В каталоге — меры групп ИАФ, УПД, ОПС, АНЗ и ЗИС, "
        "для которых есть свидетельства сканирования и инвентаря. Уровень защищённости "
        "ПДн (УЗ-1…УЗ-4), выбор и адаптация базового набора, обязанности оператора по "
        "152-ФЗ (согласия, локализация, уведомление Роскомнадзора) и организационные "
        "меры не представлены. ФСТЭК опубликовала проект приказа на замену № 21 с "
        "01.09.2026 — каталог будет перепривязан, когда его текст станет окончательным."
    ),
    controls=(
        Control(
            control_id="ИАФ.4",
            title="Управление средствами аутентификации",
            signals=(sig.WEAK_CREDENTIALS,),
            rationale=(
                "Пароль по умолчанию или отсутствующий пароль — аутентификатор, который так и не задали. Именно это смотрит мера."
            ),
        ),
        Control(
            control_id="УПД.3",
            title="Управление информационными потоками между устройствами и сегментами",
            combinations=(_ADMIN_FROM_UNTRUSTED,),
            rationale=(
            "Административный или СУБД-порт доступен из сети, которую наблюдение пометило как недоверенную."
            ),
        ),
        Control(
            control_id="УПД.13",
            title="Реализация защищённого удалённого доступа через внешние сети",
            combinations=(_CLEARTEXT_FROM_UNTRUSTED, _WEAK_AUTH_FROM_UNTRUSTED),
            rationale=(
                "Сервис с открытым протоколом или слабой аутентификацией наблюдался как доступный из интернета. Удалённый доступ не защищён."
            ),
        ),
        Control(
            control_id="ОПС.3",
            title="Установка только разрешённого к использованию программного обеспечения",
            signals=(sig.UNASSESSABLE_SOFTWARE,),
            requires=(SOURCE_ENDPOINT_INVENTORY,),
            rationale=(
                "Сопоставитель не смог отнести пакет к известной экосистеме. Нельзя показать, что ПО входит в разрешённый перечень."
            ),
        ),
        Control(
            control_id="АНЗ.1",
            title="Выявление, анализ и оперативное устранение уязвимостей",
            signals=(sig.UNPATCHED_CVE,),
            severity_floor="high",
            rationale=(
                "Открыты критичные и высокие CVE. Та же оценка «известных уязвимостей», что у КУ приказа № 117 и АУД.2 приказа № 239."
            ),
        ),
        Control(
            control_id="АНЗ.1-эксплуатация",
            title="Оперативное устранение известных эксплуатируемых уязвимостей",
            signals=(sig.KNOWN_EXPLOITED,),
            severity_floor="high",
            rationale=(
                "Находка есть в каталоге известной эксплуатации (CISA KEV) и всё ещё открыта. Устранение по этой мере не сделано."
            ),
        ),
        Control(
            control_id="АНЗ.2",
            title="Контроль установки обновлений программного обеспечения",
            signals=(sig.OVERDUE_REMEDIATION, sig.OVERDUE_FSTEC_WINDOW),
            rationale=(
                "Находка просрочена либо по сроку организации, либо по окну ФСТЭК для её серьёзности. Обновление не установлено ни по одним из этих часов."
            ),
        ),
        Control(
            control_id="АНЗ.3",
            title="Контроль параметров настройки и правильности функционирования ПО и СЗИ",
            signals=(sig.MISCONFIGURATION,),
            rationale="На наблюдаемых сервисах есть небезопасная настройка.",
        ),
        Control(
            control_id="АНЗ.4",
            title="Контроль состава технических средств, программного обеспечения и СЗИ",
            signals=(sig.STALE_ASSET,),
            requires=(SOURCE_ASSETS,),
            rationale=(
                "Актив всё ещё в реестре, но прогон его больше не видит. Состав средств не под контролем. Программная половина — ОПС.3, ей нужен инвентарь конечных точек, этот пункт его не требует."
            ),
        ),
        Control(
            control_id="АНЗ.5",
            title="Контроль правил генерации и смены паролей, учётных записей и полномочий",
            signals=(sig.WEAK_CREDENTIALS,),
            rationale="Сервис принимает учётные данные по умолчанию, общие или отсутствующие.",
        ),
        Control(
            control_id="ЗИС.3",
            title="Защита информации при передаче по каналам связи за пределы контролируемой зоны",
            signals=(sig.WEAK_CRYPTOGRAPHY,),
            rationale=(
            "На сервисе устаревший TLS, слабый шифр или сертификат, который сканер пометил недействительным."
            ),
        ),
        Control(
            control_id="ЗИС.3-протокол",
            title="Открытые и устаревшие протоколы при передаче информации за пределы контролируемой зоны",
            signals=(sig.INSECURE_PROTOCOL,),
            rationale="На сервисе открытый или устаревший протокол.",
        ),
        Control(
            control_id="ЗИС.17",
            title="Сегментирование информационной системы и защита периметров сегментов",
            combinations=(_ADMIN_FROM_UNTRUSTED,),
            rationale="Интерфейс управления или СУБД доступен через периметр.",
        ),
    ),
)


_FSTEC_239 = Framework(
    framework_id="fstec-239",
    name="ФСТЭК № 239 (КИИ)",
    version="2017",
    scope_note=(
        "Приказ ФСТЭК России от 25.12.2017 № 239 — требования по обеспечению безопасности "
        "значимых объектов КИИ (187-ФЗ). В каталоге — меры групп АУД, ОПО, УКФ, ИАФ, УПД и "
        "ЗИС, наблюдаемые платформой. Категория значимости объекта, состав базового "
        "набора по категории, взаимодействие с ГосСОПКА, реагирование на инциденты и "
        "организационные меры не представлены. Уровень опасности уязвимости по методике "
        "ФСТЭК заменён серьёзностью находки по CVSS."
    ),
    controls=(
        Control(
            control_id="АУД.1",
            title="Инвентаризация информационных ресурсов",
            signals=(sig.STALE_ASSET,),
            requires=(SOURCE_ASSETS,),
            rationale=(
                "Актив есть в реестре, но недавний прогон его не видел. Такой учёт нельзя считать поддерживаемым."
            ),
        ),
        Control(
            control_id="АУД.1-классификация",
            title="Классификация учитываемых информационных ресурсов",
            signals=(sig.UNCLASSIFIED_ASSET,),
            requires=(SOURCE_ASSETS,),
            rationale=(
                "У актива нет ни среды, ни класса данных. Его нельзя ни поставить на учёт, ни обоснованно снять."
            ),
        ),
        Control(
            control_id="АУД.2",
            title="Анализ уязвимостей и их устранение",
            signals=(sig.UNPATCHED_CVE,),
            severity_floor="high",
            rationale=(
                "Открыты критичные и высокие CVE. Та же оценка «известных уязвимостей», что у КУ приказа № 117 и АНЗ.1 приказа № 21. Мера требует устранения, а не только факта сканирования."
            ),
        ),
        Control(
            control_id="АУД.2-эксплуатация",
            title="Устранение известных эксплуатируемых уязвимостей",
            signals=(sig.KNOWN_EXPLOITED,),
            severity_floor="high",
            rationale=(
                "Находка есть в каталоге известной эксплуатации (CISA KEV) и всё ещё открыта. Устранение по этой мере не сделано."
            ),
        ),
        Control(
            control_id="ОПО.4",
            title="Установка обновлений программного обеспечения",
            signals=(sig.OVERDUE_REMEDIATION, sig.OVERDUE_FSTEC_WINDOW),
            rationale=(
                "Находка просрочена либо по сроку субъекта, либо по окну ФСТЭК для её серьёзности. Обновление не установлено ни по одним из этих часов."
            ),
        ),
        Control(
            control_id="УКФ.3",
            title="Установка только разрешённого к использованию программного обеспечения",
            signals=(sig.UNASSESSABLE_SOFTWARE,),
            requires=(SOURCE_ENDPOINT_INVENTORY,),
            rationale="Сопоставитель не смог оценить установленное ПО.",
        ),
        Control(
            control_id="ИАФ.4",
            title="Управление средствами аутентификации",
            signals=(sig.WEAK_CREDENTIALS,),
            rationale="На сервисе наблюдаются учётные данные по умолчанию, анонимный или беспарольный вход.",
        ),
        Control(
            control_id="ИАФ.7",
            title="Защита аутентификационной информации при передаче",
            signals=(sig.INSECURE_PROTOCOL,),
            rationale=(
                "Telnet, FTP и незашифрованное управление передают учётные данные открытым текстом. Мера защищает именно эту передачу."
            ),
        ),
        Control(
            control_id="УПД.13",
            title="Реализация защищённого удалённого доступа",
            combinations=(_CLEARTEXT_FROM_UNTRUSTED, _WEAK_AUTH_FROM_UNTRUSTED),
            rationale=(
            "Сервис с открытым протоколом или слабой аутентификацией наблюдался как доступный из интернета."
            ),
        ),
        Control(
            control_id="ЗИС.2",
            title="Защита периметра информационной (автоматизированной) системы",
            combinations=(_ADMIN_FROM_UNTRUSTED,),
            rationale=(
            "Административный или СУБД-порт доступен из сети, которую наблюдение пометило как недоверенную."
            ),
        ),
        Control(
            control_id="ЗИС.8",
            title="Сокрытие архитектуры и конфигурации системы",
            signals=(sig.INFORMATION_DISCLOSURE,),
            rationale="Веб-сервис раскрывает версию, конфигурацию или диагностические сведения.",
        ),
        Control(
            control_id="ЗИС.19",
            title="Защита информации при её передаче по каналам связи",
            signals=(sig.WEAK_CRYPTOGRAPHY,),
            rationale=(
            "На сервисе устаревший TLS, слабый шифр или сертификат, который сканер пометил недействительным."
            ),
        ),
        Control(
            control_id="ЗИС.19-протокол",
            title="Открытые и устаревшие протоколы при передаче информации по каналам связи",
            signals=(sig.INSECURE_PROTOCOL,),
            rationale="На сервисе открытый или устаревший протокол.",
        ),
    ),
)


_FZ_187 = Framework(
    framework_id="fz-187",
    name="187-ФЗ (Безопасность КИИ РФ)",
    version="2017",
    scope_note=(
        "Федеральный закон от 26.07.2017 № 187-ФЗ «О безопасности критической информационной "
        "инфраструктуры Российской Федерации» и нормативные акты ФСТЭК России (приказы № 235 "
        "и № 239). Включает технические контроли безопасности объектов КИИ: инвентаризацию и "
        "учёт активов, анализ уязвимостей, соблюдение сроков устранения уязвимостей по методике "
        "ФСТЭК, контроль конфигураций и обновлений, защиту периметра, безопасную аутентификацию "
        "и шифрование каналов связи. Категорирование объектов КИИ (127-ПП), модель угроз "
        "(ФСТЭК 2021), регламент взаимодействия с НКЦКИ/ГосСОПКА и организационные меры "
        "подлежат оценке субъектом КИИ вне автоматического инструментального сканирования. "
        "Шифры КИИ.* — обозначения этого каталога, их нет в 187-ФЗ и в приказах "
        "№ 235 и № 239. В отчёте стоит пункт или мера, на которую опирается наблюдение, "
        "а не шифр каталога."
    ),
    controls=(
        Control(
            control_id="КИИ.ИНВ",
            citation="№ 235 п. 3.2",
            title="Учёт информационных ресурсов объектов КИИ (п. 3.2 № 235)",
            signals=(sig.STALE_ASSET,),
            requires=(SOURCE_ASSETS,),
            rationale=(
                "Актив есть в реестре, но недавний прогон его не видел. В учёте ресурсов субъекта его нет. Категорирование значимости в этот пункт не входит."
            ),
        ),
        Control(
            control_id="КИИ.ИНВ-владелец",
            citation="№ 235 п. 3.2",
            title="Назначение владельцев информационных ресурсов объектов КИИ (п. 3.2 № 235)",
            signals=(sig.UNOWNED_ASSET,),
            requires=(SOURCE_ASSETS,),
            rationale=(
                "У актива нет владельца. Реестр субъекта не может указать, кто за ресурс отвечает."
            ),
        ),
        Control(
            control_id="КИИ.ИНВ-классификация",
            citation="№ 235 п. 3.2",
            title="Классификация информационных ресурсов объектов КИИ (п. 3.2 № 235)",
            signals=(sig.UNCLASSIFIED_ASSET,),
            requires=(SOURCE_ASSETS,),
            rationale=(
                "У актива нет ни среды, ни класса данных. Его нельзя ни поставить на учёт, ни обоснованно снять."
            ),
        ),
        Control(
            control_id="КИИ.УЯЗ",
            citation="№ 239 АУД.2",
            title="Анализ и выявление уязвимостей в программно-аппаратных комплексах КИИ (п. 24 № 235, АУД.2 № 239)",
            signals=(sig.UNPATCHED_CVE,),
            severity_floor="high",
            rationale=(
                "На наблюдаемых компонентах открыты критичные или высокие уязвимости. Пункт фиксирует это наблюдение, а не соответствие закону."
            ),
        ),
        Control(
            control_id="КИИ.УЯЗ-эксплуатация",
            citation="№ 239 АУД.2",
            title="Устранение известных эксплуатируемых уязвимостей в компонентах КИИ (АУД.2 № 239)",
            signals=(sig.KNOWN_EXPLOITED,),
            severity_floor="high",
            rationale=(
                "На наблюдаемом компоненте открыта уязвимость из каталога известной эксплуатации. Устранение по этому пункту не сделано."
            ),
        ),
        Control(
            control_id="КИИ.СРОКИ",
            citation="№ 239 ОПО.4",
            title="Соблюдение регламентных сроков устранения уязвимостей (Руководство ФСТЭК России, ОПО.4 № 239)",
            signals=(sig.OVERDUE_FSTEC_WINDOW,),
            rationale=(
                "Находка открыта дольше окна регулятора: 24 часа для критичной, 7 суток для высокой, 28 суток для средней, 120 суток для низкой."
            ),
        ),
        Control(
            control_id="КИИ.ОПО",
            citation="№ 239 ОПО.4",
            title="Управление обновлениями программного обеспечения (ОПО.4 № 239)",
            signals=(sig.OVERDUE_REMEDIATION,),
            rationale=(
                "Находка просрочена по сроку, который задал сам оператор. Окно регулятора — отдельный пункт КИИ.СРОКИ. Этот пункт читает только часы организации и только находки."
            ),
        ),
        Control(
            control_id="КИИ.УКФ",
            citation="№ 239 УКФ.3",
            title="Контроль состава программного обеспечения на конечных точках (УКФ.3 № 239)",
            signals=(sig.UNASSESSABLE_SOFTWARE,),
            requires=(SOURCE_ENDPOINT_INVENTORY,),
            rationale=(
                "Сопоставитель не смог оценить ПО на конечной точке. Пункт оценивается, только если инвентарь конечных точек есть."
            ),
        ),
        Control(
            control_id="КИИ.КОНФ",
            citation="п. 235, УКФ № 239",
            title="Контроль параметров настройки и безопасной конфигурации ПО и СЗИ (п. 235, УКФ № 239)",
            signals=(sig.MISCONFIGURATION,),
            rationale=(
                "На наблюдаемом сервисе есть небезопасная настройка. Она видна из результатов сканирования."
            ),
        ),
        Control(
            control_id="КИИ.КОНФ-раскрытие",
            citation="п. 235, УКФ № 239",
            title="Сокрытие избыточного раскрытия сведений о компонентах КИИ (УКФ № 239)",
            signals=(sig.INFORMATION_DISCLOSURE,),
            rationale=(
                "На сервисе видны баннер, версия или диагностическая страница. Мера требует это скрыть."
            ),
        ),
        Control(
            control_id="КИИ.ИАФ",
            citation="№ 239 ИАФ.4",
            title="Идентификация, аутентификация и защита учётных данных (ИАФ.4 № 239)",
            signals=(sig.WEAK_CREDENTIALS,),
            rationale=(
                "На компоненте принимаются учётные данные по умолчанию или слабая аутентификация."
            ),
        ),
        Control(
            control_id="КИИ.ИАФ-передача",
            citation="№ 239 ИАФ.7",
            title="Защита аутентификационной информации при передаче по каналам связи (ИАФ.7 № 239)",
            signals=(sig.INSECURE_PROTOCOL,),
            rationale=(
                "Учётные данные передаются по незашифрованному протоколу."
            ),
        ),
        Control(
            control_id="КИИ.СЕТЬ",
            citation="№ 239 ЗИС.2",
            title="Защита периметра и сегментирование сетей объектов КИИ (ЗИС.2, УПД.3 № 239)",
            combinations=(_ADMIN_FROM_UNTRUSTED,),
            rationale=(
                "Административный или СУБД-порт доступен из сети, которую наблюдение пометило как недоверенную."
            ),
        ),
        Control(
            control_id="КИИ.КАНАЛЫ",
            citation="№ 239 ЗИС.19",
            title="Криптографическая защита данных при передаче по каналам связи (ЗИС.19 № 239)",
            signals=(sig.WEAK_CRYPTOGRAPHY,),
            rationale=(
                "На канале устаревший TLS, слабый шифр или сертификат, который сканер пометил недействительным."
            ),
        ),
        Control(
            control_id="КИИ.КАНАЛЫ-протокол",
            citation="№ 239 ЗИС.19",
            title="Открытые и устаревшие протоколы при передаче данных по каналам связи КИИ (ЗИС.19 № 239)",
            signals=(sig.INSECURE_PROTOCOL,),
            rationale=(
                "На наблюдаемом сервисе открытый или устаревший протокол."
            ),
        ),
        Control(
            control_id="КИИ.УДАЛ",
            citation="№ 239 УПД.13",
            title="Защищённый удалённый доступ к объектам КИИ (УПД.13 № 239)",
            combinations=(_CLEARTEXT_FROM_UNTRUSTED, _WEAK_AUTH_FROM_UNTRUSTED),
            rationale=(
                "Удалённый доступ из интернета наблюдается без стойкой аутентификации."
            ),
        ),
    ),
)


_GOST_57580_1 = Framework(
    framework_id="gost-r-57580.1-2017",
    name="ГОСТ Р 57580.1",
    version="2017",
    scope_note=(
        "ГОСТ Р 57580.1-2017 «Защита информации финансовых организаций. Базовый состав "
        "организационных и технических мер», применяемый по положениям Банка России "
        "(683-П, 757-П и др.). В каталоге — технические меры процессов 1–3 (ИУ, СМЭ, ЗВС, "
        "ЦЗИ), для которых есть свидетельства сканирования и инвентаря. Уровень защиты "
        "(1–3), контуры безопасности, организационные меры (О/Н) и оценка соответствия по "
        "ГОСТ Р 57580.2 не представлены."
    ),
    controls=(
        Control(
            control_id="ИУ.1",
            title="Учёт созданных, используемых и (или) эксплуатируемых ресурсов доступа",
            signals=(sig.STALE_ASSET,),
            requires=(SOURCE_ASSETS,),
            rationale=(
                "Актив есть в реестре, но недавний прогон его не видел. Учёт ресурса доступа его не покрывает."
            ),
        ),
        Control(
            control_id="ИУ.1-владелец",
            title="Назначение ответственных за учитываемые ресурсы доступа",
            signals=(sig.UNOWNED_ASSET,),
            requires=(SOURCE_ASSETS,),
            rationale=(
                "У актива нет владельца. Реестр не может указать, кто за ресурс отвечает."
            ),
        ),
        Control(
            control_id="ИУ.1-классификация",
            title="Классификация учитываемых ресурсов доступа",
            signals=(sig.UNCLASSIFIED_ASSET,),
            requires=(SOURCE_ASSETS,),
            rationale=(
                "У актива нет ни среды, ни класса данных. Его нельзя ни поставить на учёт, ни обоснованно снять."
            ),
        ),
        Control(
            control_id="СМЭ.3",
            title="Межсетевое экранирование сегментов контуров безопасности",
            combinations=(_ADMIN_FROM_UNTRUSTED,),
            rationale=(
            "Административный или СУБД-порт доступен из сети, которую наблюдение пометило как недоверенную."
            ),
        ),
        Control(
            control_id="ЗВС.1",
            title="Защищённые сетевые протоколы при доступе через неконтролируемые каналы",
            signals=(sig.WEAK_CRYPTOGRAPHY,),
            rationale=(
            "На сервисе устаревший TLS, слабый шифр или сертификат, который сканер пометил недействительным."
            ),
        ),
        Control(
            control_id="ЗВС.1-протокол",
            title="Открытые и устаревшие протоколы при доступе через неконтролируемые каналы",
            signals=(sig.INSECURE_PROTOCOL,),
            rationale="На сервисе открытый или устаревший протокол.",
        ),
        Control(
            control_id="ЦЗИ.2",
            title="Устранение уязвимостей, допускающих взаимодействие внутренних сетей с Интернетом",
            combinations=((sig.UNPATCHED_CVE, sig.INTERNET_EXPOSED),),
            severity_floor="high",
            rationale=(
                "Открыты критичные и высокие CVE на сервисе, который наблюдался как доступный из интернета. Внутренняя CVE этот пункт не роняет: мера говорит о границе с интернетом."
            ),
        ),
        Control(
            control_id="ЦЗИ.4",
            title="Устранение уязвимостей, допускающих несанкционированный логический доступ",
            signals=(sig.WEAK_CREDENTIALS,),
            rationale=(
                "На контуре всё ещё открыт вход по умолчанию или без аутентификации. Пункт смотрит именно на этот доступ."
            ),
        ),
        Control(
            control_id="ЦЗИ.4-эксплуатация",
            title="Устранение известных эксплуатируемых уязвимостей, допускающих логический доступ",
            signals=(sig.KNOWN_EXPLOITED,),
            rationale=(
                "Открыта уязвимость, известная как используемая для получения доступа."
            ),
        ),
        Control(
            control_id="ЦЗИ.5",
            title="Устранение уязвимостей, допускающих несанкционированный удалённый доступ",
            combinations=(_CLEARTEXT_FROM_UNTRUSTED, _WEAK_AUTH_FROM_UNTRUSTED),
            rationale=(
            "Сервис с открытым протоколом или слабой аутентификацией наблюдался как доступный из интернета."
            ),
        ),
        Control(
            control_id="ЦЗИ.6",
            title="Устранение уязвимостей, допускающих доступ к ресурсам внутренних сетей",
            signals=(sig.UNPATCHED_CVE,),
            severity_floor="high",
            rationale=(
                "Открыты критичные и высокие CVE, откуда бы на контуре они ни были доступны."
            ),
        ),
        Control(
            control_id="ЦЗИ.6-эксплуатация",
            title="Устранение известных эксплуатируемых уязвимостей, допускающих доступ к внутренним сетям",
            signals=(sig.KNOWN_EXPLOITED,),
            severity_floor="high",
            rationale=(
                "Находка есть в каталоге известной эксплуатации, откуда бы на контуре она ни была доступна."
            ),
        ),
        Control(
            control_id="ЦЗИ.7",
            title="Сканирование и анализ параметров настроек серверного и сетевого оборудования",
            signals=(sig.MISCONFIGURATION,),
            rationale="На наблюдаемых сервисах есть небезопасная настройка.",
        ),
        Control(
            control_id="ЦЗИ.7-раскрытие",
            title="Сокрытие избыточного раскрытия сведений о серверном и сетевом оборудовании",
            signals=(sig.INFORMATION_DISCLOSURE,),
            rationale="На сервисе видны баннер, версия или диагностическая страница.",
        ),
        Control(
            control_id="ЦЗИ.8",
            title="Оперативное устранение уязвимостей ПО серверного и сетевого оборудования",
            signals=(sig.OVERDUE_REMEDIATION, sig.OVERDUE_FSTEC_WINDOW),
            rationale=(
                "Находка просрочена либо по сроку организации, либо по окну ФСТЭК для её серьёзности. Достаточно одних просроченных часов."
            ),
        ),
        Control(
            control_id="ЦЗИ.9",
            title="Сканирование состава и версий ПО на АРМ пользователей и персонала",
            signals=(sig.UNASSESSABLE_SOFTWARE,),
            requires=(SOURCE_ENDPOINT_INVENTORY,),
            rationale=(
                "Сопоставитель не смог оценить пакеты на рабочей станции. Версии нельзя сверить с известными уязвимостями."
            ),
        ),
    ),
)


#: The catalogues written against Russian regulators. The console and the
#: report render their statuses and recommendations in Russian for these ids;
#: PCI / CIS / ISO keep the English labels.
RU_FRAMEWORK_IDS: frozenset[str] = frozenset(
    {"fstec-117", "fstec-21", "fstec-239", "fz-187", "gost-r-57580.1-2017"}
)

#: Remediation text per signal, keyed by the closed vocabulary in
#: ``signals.py``. A recommendation fixes the *observation* — close the
#: finding, remove the exposure, fill in the owner — never the «пункт
#: приказа»: the platform does not certify compliance with any document, so
#: no entry may read as one. One text serves all five Russian catalogues
#: because the observation, not the paragraph, is what was remediated.
SIGNAL_RECOMMENDATIONS: dict[str, str] = {
    sig.UNPATCHED_CVE: (
        "Закройте открытую находку с идентификатором CVE или подтвердите ложное "
        "срабатывание. Пока находка открыта, пункт не проходит."
    ),
    sig.KNOWN_EXPLOITED: (
        "Закройте находку из каталога известной эксплуатации (CISA KEV) или "
        "подтвердите ложное срабатывание."
    ),
    sig.OVERDUE_REMEDIATION: (
        "Устраните находку до срока, который задан политикой организации, либо "
        "зафиксируйте принятие риска с согласующим и сроком."
    ),
    sig.OVERDUE_FSTEC_WINDOW: (
        "Устраните находку, вышедшую за окно руководства ФСТЭК (24 ч / 7 сут / "
        "4 нед / 4 мес по серьёзности находки). Это часы регулятора, не SLA организации."
    ),
    sig.INTERNET_EXPOSED: (
        "Уберите критичную или высокую находку с сервиса, наблюдаемого как "
        "доступный из интернета, либо снимите наблюдаемую экспозицию, если она ошибочна."
    ),
    sig.WEAK_CRYPTOGRAPHY: (
        "Отключите устаревшие версии TLS, слабые шифры и сертификаты, которые "
        "сканер пометил недействительными."
    ),
    sig.INSECURE_PROTOCOL: (
        "Отключите открытый или устаревший протокол (Telnet, FTP, SMBv1 и "
        "аналоги) на наблюдаемом сервисе."
    ),
    sig.WEAK_CREDENTIALS: (
        "Смените учётные данные по умолчанию и закройте анонимный или "
        "беспарольный вход на наблюдаемом сервисе."
    ),
    sig.MISCONFIGURATION: (
        "Уберите наблюдаемую небезопасную настройку (листинг, отладка, открытая "
        "панель, отсутствующий заголовок)."
    ),
    sig.EXPOSED_ADMIN_SERVICE: (
        "Закройте административный или СУБД-порт от сети, наблюдаемой как "
        "недоверенная. Сам по себе открытый порт во внутренней сети пункт не роняет."
    ),
    sig.INFORMATION_DISCLOSURE: (
        "Скройте баннер, версию и диагностические страницы на наблюдаемом сервисе."
    ),
    sig.UNOWNED_ASSET: "Назначьте владельца актива в реестре.",
    sig.UNCLASSIFIED_ASSET: (
        "Укажите среду или класс данных актива. Без этого актив не попал в "
        "учитываемый контур."
    ),
    sig.STALE_ASSET: (
        "Подтвердите актив повторным наблюдением или снимите его с учёта, если "
        "он выведен."
    ),
    sig.UNASSESSABLE_SOFTWARE: (
        "Уточните состав ПО на конечной точке так, чтобы сопоставитель смог его "
        "оценить, или удалите нераспознанное ПО."
    ),
}

FRAMEWORKS: dict[str, Framework] = {
    framework.framework_id: framework
    for framework in (
        _PCI_DSS_4_0,
        _CIS_V8,
        _ISO_27001_2022,
        _FSTEC_117,
        _FSTEC_21,
        _FSTEC_239,
        _FZ_187,
        _GOST_57580_1,
    )
}


def get_framework(framework_id: str) -> Framework | None:
    return FRAMEWORKS.get(framework_id)


def list_frameworks() -> list[dict[str, Any]]:
    return [
        {
            "framework_id": framework.framework_id,
            "name": framework.name,
            "version": framework.version,
            "scope_note": framework.scope_note,
            "control_count": len(framework.controls),
            "labels": "ru" if framework.framework_id in RU_FRAMEWORK_IDS else "en",
        }
        for framework in FRAMEWORKS.values()
    ]
