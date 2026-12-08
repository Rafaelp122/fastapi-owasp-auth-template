# Módulo `auth` (`src/app/auth/`)

Slice vertical responsável por identidade, autenticação OWASP, gerenciamento de sessões opacas no Valkey, proteção CSRF, rate limiting, lockout e controle de acesso baseado em papel (RBAC).

---

## Layout e Responsabilidades

| Arquivo | Responsabilidade | Principais símbolos |
| :--- | :--- | :--- |
| `models.py` | Persistência SQLAlchemy 2.0 (`users`) e enum de papéis | `Role` (`user`, `admin`), `User` (`email`, `password_hash`, `role`, `is_active`, `session_version`) |
| `domain.py` | Regras puras (zero I/O), limites OWASP e digests SHA-256 | `SessionPayload`, `RateLimitDecision`, `LockoutDecision`, `normalize_email`, `validate_password_policy`, `hash_session_token`, `hash_identifier`, `evaluate_rate_limit`, `evaluate_lockout` |
| `sessions.py` | Estado efêmero no Valkey, rate limit Lua atômico e CSRF HMAC | `create_valkey_client`, `ValkeyDep`, `check_rate_limit`, `create_session`, `authenticate_session`, `logout_session`, `logout_all_sessions`, `generate_csrf_token`, `verify_csrf_token` |
| `guards.py` | Dependências transversais FastAPI de autenticação, BFLA e CSRF | `get_current_user`, `CurrentUserDep`, `require_admin`, `require_csrf`, `require_csrf_on_unsafe_methods` |
| `service.py` | Casos de uso assíncronos e hashing Argon2id fora do event loop | `register_user`, `login_user`, `change_password`, `list_users` |
| `routes.py` | Contratos Pydantic v2 (`frozen=True`, `extra="forbid"`), cookies e routers | `public_auth_router`, `protected_auth_router` (`/api/v1/auth`), `admin_router` (`/api/v1/admin`) |

---

## Endpoints

| Método e Rota | Autenticação / Guards | Status | Descrição |
| :--- | :--- | :--- | :--- |
| `POST /api/v1/auth/register` | Pública (rate limit por IP) | `202` | Normaliza e-mail, valida política de senha, calcula Argon2id antes do `INSERT` e retorna resposta uniforme anti-enumeração |
| `POST /api/v1/auth/login` | Pública (rate limit IP + `(IP, email_hash)` + lockout) | `200` | Verifica credenciais (com dummy verify se ausente), rotaciona sessão anterior e emite cookie `session_id` |
| `POST /api/v1/auth/logout` | `CurrentUserDep` + `require_csrf` | `200` | Revoga apenas a sessão atual no Valkey e limpa o cookie |
| `POST /api/v1/auth/logout-all` | `CurrentUserDep` + `require_csrf` | `200` | Incrementa `User.session_version` no PostgreSQL e revoga todas as sessões ativas |
| `POST /api/v1/auth/password` | `CurrentUserDep` + `require_csrf` (rate limit `user_id + IP`) | `200` | Valida senha atual, aplica nova senha Argon2id, incrementa `session_version` e rotaciona cookie |
| `GET /api/v1/auth/me` | `CurrentUserDep` | `200` | Retorna perfil (`UserResponse`, sem `password_hash`) |
| `GET /api/v1/admin/users` | `require_admin` (BFLA) | `200` | Lista usuários com paginação limitada (`limit` 1..100, `offset >= 0`) |

---

## Controles OWASP

- **Password Storage:** `Argon2id` via `pwdlib[argon2]` executado em thread pool (`anyio.to_thread.run_sync`), mínimo de 12 caracteres (`MIN_PASSWORD_CHARS`) e máximo de 128 bytes UTF-8 (`MAX_PASSWORD_BYTES`) para prevenir DoS de CPU, com rehash automático no login.
- **Anti-Enumeração & Timing Safety:** `register_user` executa o hash antes do `INSERT` e suprime `IntegrityError` mantendo `202 Accepted`; `login_user` executa `_verify_dummy_password` quando o usuário não existe e responde sempre com `"Invalid credentials."`.
- **Session Management:** tokens opacos (`secrets.token_urlsafe(32)`) armazenados no Valkey **apenas** como digest SHA-256 (`auth:sess:{sha256}`), cookie `HttpOnly`, `SameSite=Lax`, `Secure` obrigatório fora de `development`, rotação no login, renovação deslizante (`session_renew_seconds`) e invalidação global via `session_version`.
- **CSRF & Security Headers:** double-submit cookie (`csrftoken` assinado com HMAC-SHA256 + header `x-csrftoken` comparado com `secrets.compare_digest`) exigido por `require_csrf`; `SecurityAndCsrfMiddleware` aplica `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` e `Cache-Control: no-store` em `/api/v1/auth*`.
- **Brute-Force & Rate Limiting:** script Lua atômico (`INCR`/`EXPIRE`) no Valkey retornando `429 Too Many Requests` + `Retry-After` e lockout temporário após `lockout_threshold` falhas consecutivas; `trust_proxy_headers` opt-in para `X-Forwarded-For`/`X-Real-IP`.

---

## Decisões, Ordem de Barreiras e Trade-offs

| Operação | Ordem das Barreiras | Efeitos (PostgreSQL & Valkey) | Decisão & Trade-off |
| :--- | :--- | :--- | :--- |
| **`POST /register`** | Pydantic `extra="forbid"` + `12..128` UTF-8 bytes → rate limit por IP → `Argon2id` (thread pool) → `INSERT` tratando `IntegrityError`. | Valkey incrementa janela `auth:rl:register:{client_ip}`. PostgreSQL insere `User` (`session_version=1`) apenas se o e-mail for inédito. | Retornar `202 Accepted` idêntico e calcular `Argon2id` antes do `INSERT` elimina enumeração por status ou tempo de resposta; o rate limit por IP contém o custo de CPU em colisões repetidas. |
| **`POST /login`** | Rate limit IP → rate limit `(IP + email_hash)` → lockout (`auth:lock:{email_hash}`) → lookup `User` → `Argon2id` (ou dummy verify) → limpeza de falhas / criação de sessão. | Postgres apenas lê `User` (ou atualiza hash em rehash automático). Valkey atualiza `auth:rl:login:*`, `auth:fail:{email_hash}`/`auth:lock:{email_hash}` ou grava `auth:sess:{sha256}` + cookie. | Manter contadores e lockout no Valkey evita lock/write contention no Postgres durante ataques de força bruta; o trade-off é a efemeridade do lockout caso o Valkey reinicie sem snapshot. |
| **Validação & Renovação Deslizante** | `CurrentUserDep` exige cookie → `valkey.get(auth:sess:{sha256})` → se `0 < ttl < session_renew_seconds`, `valkey.expire(...)` → `db.get(User)` → valida `is_active` e `session_version`. | Valkey lê sessão (e renova TTL apenas abaixo do limiar para reduzir writes). Postgres consulta `User` por PK sem bloqueios. | Checar `session_version` no Postgres garante revogação global imediata sem `SCAN`/`DEL` em lote no Valkey; custa 1 lookup simples por PK por request autenticado, evitando tokens revogados ativos. |
| **`POST /logout-all` & `/password`** | `CurrentUserDep` + `require_csrf` → (em `/password`: rate limit `auth:rl:pwd:{user.id}:{client_ip}`, validação da senha atual, política da nova) → `session_version += 1` → revogação/rotação. | Postgres incrementa `User.session_version` (e grava novo hash em `/password`). Valkey apaga sessão corrente (e emite nova sessão + token CSRF em `/password`). | Rotacionar a sessão em `/password` preserva a navegação do titular que acabou de trocar a senha enquanto invalida todas as demais sessões antigas via `session_version`. |

---

## Logs Estruturados e Sanitização de Erros

Todos os eventos são emitidos em JSON com `request_id` (via `ContextVar` + `X-Request-ID`) usando apenas `email_hash` e `user_id` — **nunca** senhas, tokens brutos ou cookies (chaves como `password`, `token`, `secret`, `cookie`, `authorization`, `csrf`, `session_id` são redatadas para `"[REDACTED]"` em `JsonFormatter`):

- `auth.register.accepted` (`email_hash`, `duplicate`)
- `auth.login.succeeded` (`user_id`, `email_hash`)
- `auth.login.failed` (`email_hash`, `failures`)
- `auth.login.locked` (`email_hash`, `retry_after`, `failures`)
- `auth.rate_limited` (`rate_limit_key`, `count`, `limit`, `retry_after`)
- `auth.logout` / `auth.logout_all` (`user_id`, `session_version`)
- `auth.password_changed` / `auth.password_change.failed` (`user_id`)
- `auth.session.corrupt` / `auth.session.invalidated` (`user_id`)
- `authz.admin_forbidden` (`user_id`, `role`) / `authz.csrf_forbidden` (`user_id`)

**Separação erro interno vs resposta pública (`src/app/errors.py`):**
Exceções `DomainError` (`AuthError`, `ForbiddenError`, `RateLimitError`, `ValidationDomainError`) registram `exc.internal_message` no log do servidor com `event="domain.error"` e `error_type`, mas retornam ao cliente **exclusivamente** `exc.public_detail` em `application/problem+json` (RFC 7807). Erros `422` (`RequestValidationError`) registram detalhes no servidor e expõem apenas `loc` ao cliente; `HTTPException` e falhas inesperadas `500` nunca expõem detalhes internos de PostgreSQL, Valkey ou runtime.
