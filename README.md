# Rayhunter Signalling Detector — experimental TP-Link fork

This private development project combines EFF Rayhunter v0.13.0 with portable Orbic-Rayhunter detectors, LPP/RRLP positioning detection, and an experimental LTE Type 0 SMS analyzer. The [null-paging session classifier](docs/null-paging.md) supports explicitly labeled synthetic offline replay, but has no validated live modem adapter. New analyzers default to disabled. See [coverage](docs/coverage.md), [source attribution](docs/porting.md), [implementation status](docs/STATUS.md) and [checklist](docs/TODO.md).

[Location evidence, incident reporting and privacy controls](docs/location-incidents-privacy.md) document report v3, default-local notification/export settings and retention defaults.

**Do not install on a production hotspot yet.** Build tests cannot establish real-world detection or post-install recovery; no physical hardware was used. SS7 core-network visibility is not claimed. The monitored device is the hotspot modem itself.

## Upstream README (EFF Rayhunter)

# Rayhunter
![Tests](https://github.com/EFForg/rayhunter/actions/workflows/main.yml/badge.svg)

![Rayhunter Logo - An Orca taking a bite out of a cellular signal bar](https://www.eff.org/files/styles/media_browser_preview/public/banner_library/rayhunter-banner.png)

Rayhunter is a project for detecting IMSI catchers, also known as cell-site simulators or stingrays. It was first designed to run on a cheap mobile hotspot called the Orbic RC400L, but thanks to community efforts, it can [support some other devices as well](https://efforg.github.io/rayhunter/supported-devices.html).
It's also designed to be as easy to install and use as possible, regardless of your level of technical skills, and to minimize false positives. 

&rarr;  Check out the [installation guide](https://efforg.github.io/rayhunter/installation.html) to get started.

&rarr; To learn more about the aim of the project, and about IMSI catchers in general, please check out our [introductory blog post](https://www.eff.org/deeplinks/2025/03/meet-rayhunter-new-open-source-tool-eff-detect-cellular-spying). 

&rarr; For discussion, help, or to join the mattermost channel and get involved with the project and community check out the [many ways listed here](https://efforg.github.io/rayhunter/support-feedback-community.html)!

&rarr; To learn more about the project in general check out the [Rayhunter Book](https://efforg.github.io/rayhunter/).

**LEGAL DISCLAIMER:** Use this program at your own risk. We believe running this program does not currently violate any laws or regulations in the United States. However, we are not responsible for civil or criminal liability resulting from the use of this software. If you are located outside of the US please consult with an attorney in your country to help you assess the legal risks of running this program.

*Good Hunting!*
