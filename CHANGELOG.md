# Changelog

Formato basado en [Keep a Changelog](https://keepachangelog.com/).

## [Unreleased]

### Added
- Documentación de proyecto: `README`, `LICENSE` (MIT), `CONTRIBUTING`,
  `SECURITY`, `.env.example` y diagrama de arquitectura.
- Integración continua (GitHub Actions): tests rápidos + lint + bandit.
- Configuración de tooling: `ruff`, `black`, `mypy`, `pre-commit`.
- Score de confianza por hallazgo en los ataques (`confidence`).
- Verificación automática del parche: tras aplicar un fix se re-lanza el
  ataque puntual para confirmar que ya no funciona.
- Mapeo recon: versión de servidor detectada → posibles CVE.
- Reporte PDF de hallazgos.
- Mini-target secundario para demostrar transversalidad de las clases
  OWASP.

### Changed
- Reducción de falsos positivos en `fuzzer`, `vectors/sql`,
  `vectors/cmd` y `recon` (baseline-aware, medianas para time-based,
  reflejo en contexto ejecutable, regex de leaks endurecidas).
- `ai_patcher` reorganizado en módulos más pequeños.
- Fuzzer: control de concurrencia y delay configurable (politeness).

### Fixed
- Regex de `filesystem-path-leak` en recon: exigía doble backslash y
  nunca matcheaba un stack trace real de Windows.
