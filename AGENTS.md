# AGENTS.md

## 1. Stack & Comandos
- Gerenciador: `uv` (Python >=3.12, nunca `pip` global).
- Infra local: `docker compose up -d --wait` (PostgreSQL 17 em `5434` + Valkey 8 em `6381`).
- Migrações: `uv run alembic upgrade head`.
- Checagens: `uv run ruff check . && uv run ruff format --check . && uv run basedpyright && uv run pytest`.

## 2. Estrutura & Fronteiras (Scope S)
- Slices planos em `src/app/auth/` (`models.py`, `domain.py`, `guards.py`, `sessions.py`, `service.py`, `routes.py`) e `src/app/items/` (`models.py`, `service.py`, `routes.py`), além de `config.py`, `db.py`, `errors.py`, `logging.py` e `main.py` (docs em `docs/auth.md` e `docs/items.md`).
- Regras puras (zero I/O) em `domain.py`; funções `async def` em `service.py` (sem classes `*Service` stateless nem `composition.py`).
- Idiomas FastAPI nativos: `Annotated[..., Depends(...)]` (`SessionDep`, `ValkeyDep`, `SettingsDep`, `CurrentUserDep`), `lifespan` para engine/Valkey, Pydantic v2 `BaseModel` (`ConfigDict(frozen=True)`) com retorno tipado nas rotas.

## 3. Regras Inegociáveis
- Zero `RepositoryPort`, `UnitOfWork` Protocol, `InMemoryRepository` ou scripts AST customizados / `tach.toml`.
- OWASP obrigatório: Argon2id (`pwdlib`), senha 12–128 bytes UTF-8, anti-enumeração timing-safe, sessão opaca via SHA-256 no Valkey + cookie `HttpOnly; SameSite=Lax`, rotação no login, `logout-all` via `session_version`, auth + CSRF **opt-out** na raiz (`protected_router` + `require_csrf_on_unsafe_methods`), rate limit Lua (`429` + `Retry-After`) + lockout e Anti-IDOR por `owner_id`.
- Erros internos contextuais (valor ofensivo + formato esperado) mapeados para RFC 7807 (`application/problem+json`) sanitizado (422 só `loc`, >=500 genérico); logs JSON em `logging.py` com `X-Request-ID`, eventos `auth.*`/`authz.*`/`items.*` e redação de segredos.

## 4. Definition of Done
- `ruff check`, `ruff format --check`, `basedpyright`, `pytest` (contra Postgres e Valkey reais) e `gitleaks` passam com código de saída 0.
