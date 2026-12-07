# FastAPI OWASP Auth Template

Template enxuto de autenticação e autorização no padrão **OWASP** construído com **FastAPI + PostgreSQL 17 + Valkey 8**, criado como exemplo prático de referência da skill [`lean-python-architect`](https://github.com/Rafaelp122/lean-python-architect).

---

## Motivação e Contexto

Este repositório demonstra na prática que **segurança rigorosa não exige arquitetura inchada**.

Em vez de espalhar autenticação por dezenas de arquivos com `RepositoryPort`, `UnitOfWork` Protocol, `InMemoryRepository` fakes, fábricas `composition.py` ou scripts AST customizados, este template aplica os princípios da [`lean-python-architect`](https://github.com/Rafaelp122/lean-python-architect) (**Escopo S — App Enxuta**):

* **Idiomas e baterias nativas primeiro:** usa `Annotated[..., Depends(...)]` (`SessionDep`, `ValkeyDep`, `SettingsDep`, `CurrentUserDep`), `lifespan` gerenciando `AsyncEngine`/`async_sessionmaker` e `redis.asyncio.Redis`, `APIRouter` com prefixo/tags declarados no próprio router, Pydantic v2 `BaseModel` (`ConfigDict(frozen=True)`) com retorno tipado e `pwdlib[argon2]` via `anyio.to_thread.run_sync`.
* **Sem abstrações especulativas:** zero interfaces/ports sobre PostgreSQL ou Valkey; persistência e sessão são testadas contra **containers reais** com limpeza por teste.
* **Separação por responsabilidade e chamador:** `auth/` mantém tudo plano em arquivos coesos — separando apenas `guards.py` (dependências transversais `get_current_user`, `require_admin`, `require_csrf`) e `sessions.py` (estado efêmero no Valkey + rate limit Lua + CSRF HMAC) dos fluxos de credenciais (`service.py`) e rotas (`routes.py`).
* **Governança mínima:** [AGENTS.md](AGENTS.md) com 20 linhas + tooling padrão (`uv`, `ruff`, `basedpyright`, `pytest`).

> **Por que é um template e não um pacote `pip`?**
> Autenticação real muda conforme o modelo de usuário, papéis e regras de cada produto. Copiar este slice e adaptá-lo direto no repositório destino evita o inchaço de uma biblioteca genérica cheia de ganchos e configurações.

---

## Critérios OWASP Implementados

| Controle / Guia OWASP | O que foi implementado | Onde no código |
| :--- | :--- | :--- |
| **Password Storage** | Hash `Argon2id` via `pwdlib[argon2]` fora do event loop (`anyio.to_thread.run_sync`), política de 12 chars mínimos e limite de 128 bytes UTF-8 (anti-DoS de CPU), rehash automático no login | [`src/app/auth/domain.py`](src/app/auth/domain.py), [`src/app/auth/service.py`](src/app/auth/service.py) |
| **Anti-Enumeração & Timing Safety** | Dummy verify com Argon2id quando o usuário não existe no login; `POST /register` calcula o hash antes do `INSERT` e retorna `202 Accepted` uniforme sem revelar contas existentes; resposta única `"Invalid credentials."` | [`src/app/auth/service.py`](src/app/auth/service.py), [`src/app/auth/routes.py`](src/app/auth/routes.py) |
| **Session Management** | Tokens opacos aleatórios (`secrets.token_urlsafe(32)`), persistindo **apenas o digest SHA-256** no Valkey (`auth:sess:{sha256}`); cookies `HttpOnly`, `SameSite=Lax`, `Secure` obrigatório fora de `development`; rotação no login (anti-*session fixation*); `/logout` e `/logout-all` instantâneo via `session_version` | [`src/app/auth/sessions.py`](src/app/auth/sessions.py), [`src/app/auth/routes.py`](src/app/auth/routes.py), [`src/app/config.py`](src/app/config.py) |
| **CSRF & Security Headers** | Verificação explícita double-submit cookie (`csrftoken` assinado com HMAC + header `x-csrftoken` via `secrets.compare_digest`) como dependência `require_csrf` nas rotas mutáveis autenticadas (`/logout`, `/logout-all`, `/password`, `POST/DELETE /items`); middleware ASGI com `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` e `Cache-Control: no-store` em `/api/v1/auth/*` | [`src/app/auth/guards.py`](src/app/auth/guards.py), [`src/app/auth/sessions.py`](src/app/auth/sessions.py), [`src/app/main.py`](src/app/main.py) |
| **Brute-Force & Rate Limiting (API4)** | Contadores atômicos em script Lua (`INCR`/`EXPIRE`) no Valkey por IP (`/register` e `/login`), por `(IP + hash do e-mail)` no `/login` e por `(user_id + IP)` no `/password` retornando `429` + `Retry-After`; lockout temporário após 5 falhas; `trust_proxy_headers` opt-in | [`src/app/auth/sessions.py`](src/app/auth/sessions.py), [`src/app/auth/service.py`](src/app/auth/service.py), [`src/app/auth/routes.py`](src/app/auth/routes.py) |
| **Autorização BOLA/IDOR (API1) & BFLA (API5)** | Guard `require_admin` em `/api/v1/admin/users`, isolamento estrito por `owner_id` no slice de exemplo `items/` e paginação limitada (`Query(ge=1, le=100)`, `Query(ge=0)`) em listagens | [`src/app/auth/guards.py`](src/app/auth/guards.py), [`src/app/items/service.py`](src/app/items/service.py), [`src/app/items/routes.py`](src/app/items/routes.py) |
| **Error Handling & Fail-Fast Config** | Erros internos contextuais (*valor ofensivo + formato esperado*) traduzidos para **RFC 7807** (`application/problem+json`) sem vazar detalhes internos: `DomainError` expõe apenas `public_detail`; `422` expõe apenas `loc` (sem `msg`/`type`/`ctx` crus do Pydantic); `HTTPException` `4xx` retorna frase HTTP segura e `>= 500`/erros inesperados retornam `"An unexpected error occurred."`; `SECRET_KEY >= 32 bytes` e `COOKIE_SECURE=True` obrigatórios fora de `development` | [`src/app/errors.py`](src/app/errors.py), [`src/app/config.py`](src/app/config.py) |
| **Structured JSON Logging & Correlation** | Logs estruturados em JSON (`stdlib` `logging` + `json` + `ContextVar`) com correlação `X-Request-ID`, log de acesso HTTP (`method`, `path`, `status_code`, `duration_ms`), eventos de segurança (`auth.*`, `authz.*`, `items.*`) via `email_hash`/`user_id` e redação automática de chaves sensíveis (`password`, `token`, `secret`, `cookie`, `authorization`, `csrf`, `session_id`) | [`src/app/logging.py`](src/app/logging.py), [`src/app/main.py`](src/app/main.py) |

---

## Documentação dos Módulos

* [`docs/auth.md`](docs/auth.md) — Arquitetura de `src/app/auth/`, endpoints, controles OWASP, eventos de log estruturado e sanitização de erros.
* [`docs/items.md`](docs/items.md) — Arquitetura de `src/app/items/`, isolamento Anti-IDOR por `owner_id`, paginação limitada, logs e erros.

---

## Estrutura do Projeto

```text
.
├── AGENTS.md                        # Governança enxuta
├── pyproject.toml                   # uv, ruff (FAST/S/ASYNC/B/SIM/UP/I/RUF), basedpyright (strict), pytest
├── compose.yaml                     # PostgreSQL 17 (5434) + Valkey 8 (6381)
├── alembic/                         # Migrações de schema (users + items)
├── docs/                            # Documentação modular
│   ├── auth.md                      # Módulo auth, OWASP, logs e erros
│   └── items.md                     # Módulo items, Anti-IDOR e paginação
├── src/app/
│   ├── config.py                    # Settings fail-fast fora de development + SettingsDep
│   ├── db.py                        # SQLAlchemy 2.0 Base, engine/session_maker e SessionDep
│   ├── errors.py                    # Hierarquia DomainError -> RFC 7807 sanitizado + logs internos
│   ├── logging.py                   # JsonFormatter, redação de segredos, ContextVar request_id
│   ├── main.py                      # App FastAPI, lifespan, middleware ASGI (headers/CSRF/X-Request-ID/access log)
│   ├── auth/
│   │   ├── models.py                # Role (StrEnum) e User (Base)
│   │   ├── domain.py                # Regras puras, bounds, SHA-256, decisões rate-limit/lockout
│   │   ├── guards.py                # get_current_user (CurrentUserDep), require_admin, require_csrf
│   │   ├── sessions.py              # Sessões opacas no Valkey, Lua rate limit, CSRF HMAC, ValkeyDep
│   │   ├── service.py               # register, login, change_password, list_users, Argon2id
│   │   └── routes.py                # Contratos Pydantic v2 frozen, cookies, auth_router, admin_router
│   └── items/                       # Slice mínimo de referência para testar Anti-IDOR (API1)
│       ├── models.py
│       ├── service.py
│       └── routes.py
└── tests/
    ├── conftest.py                  # Fixtures contra Postgres 17 (5434) e Valkey 8 (6381) reais
    ├── test_auth_domain.py          # Testes unitários puros (zero mocks)
    ├── test_auth_owasp.py           # Testes de integração de todos os controles OWASP
    ├── test_authz_idor.py           # Testes de integração BOLA/IDOR e BFLA + paginação
    └── test_logging_and_errors.py   # Testes de JSON logging, redação, X-Request-ID e sanitização RFC 7807
```

---

## Como Executar e Validar

### Pré-requisitos
* Python 3.12+
* [`uv`](https://github.com/astral-sh/uv)
* Docker e Docker Compose

### Setup local e testes
```bash
cp .env.example .env
docker compose up -d --wait
uv sync
uv run alembic upgrade head

# Qualidade e testes reais (Postgres + Valkey)
uv run ruff check .
uv run ruff format --check .
uv run basedpyright
uv run pytest -v
```

### Servidor local
```bash
uv run granian --interface asgi --reload app.main:app
```

---

## Como Usar como Template

1. Clique em **Use this template** no GitHub (ou clone o repositório).
2. Adapte `Role` e os campos de `User` em [`src/app/auth/models.py`](src/app/auth/models.py) para o seu domínio e gere uma nova migration com Alembic.
3. Substitua o slice de demonstração [`src/app/items/`](src/app/items/) pelos módulos reais da sua aplicação, mantendo o padrão de filtro explícito por titularidade (`owner_id`) ou papel via [`src/app/auth/guards.py`](src/app/auth/guards.py).

---

## Licença

MIT — veja [`LICENSE`](LICENSE).
