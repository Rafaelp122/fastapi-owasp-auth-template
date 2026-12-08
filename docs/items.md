# Módulo `items` (`src/app/items/`)

Slice vertical mínimo de referência para demonstrar isolamento estrito por titularidade (**Anti-IDOR / OWASP API1 BOLA**), proteção CSRF em mutações e paginação limitada (**OWASP API4**).

---

## Layout e Responsabilidades

| Arquivo | Responsabilidade | Principais símbolos |
| :--- | :--- | :--- |
| `models.py` | Modelo SQLAlchemy 2.0 `Item` vinculado a `users.id` | `Item` (`id`, `owner_id` FK `CASCADE` indexado, `title` `String(200)`) |
| `service.py` | Regras de negócio assíncronas e isolamento por `owner_id` | `create_item`, `list_items`, `get_item`, `delete_item` |
| `routes.py` | Contratos Pydantic v2 (`frozen=True`, `extra="forbid"`), CSRF e router `/api/v1/items` | `CreateItemRequest`, `ItemResponse`, `items_router` |

---

## Endpoints

| Método e Rota | Autenticação / Guards | Status | Descrição |
| :--- | :--- | :--- | :--- |
| `POST /api/v1/items` | `protected_router` (`CurrentUserDep` + CSRF) | `201` | Valida `title` (`1..200` chars após `strip()`) e persiste item vinculado a `current_user.id` |
| `GET /api/v1/items` | `protected_router` (`CurrentUserDep`) | `200` | Lista apenas itens do `current_user.id` com paginação limitada (`limit` 1..100, `offset >= 0`) |
| `GET /api/v1/items/{item_id}` | `protected_router` (`CurrentUserDep`) | `200` / `404` | Busca item filtrando simultaneamente por `Item.id == item_id` e `Item.owner_id == owner_id` |
| `DELETE /api/v1/items/{item_id}` | `protected_router` (`CurrentUserDep` + CSRF) | `204` / `404` | Remove item apenas se pertencer ao `current_user.id` |

---

## Isolamento Anti-IDOR e Paginação

- **Isolamento por `owner_id`:** todas as consultas (`list_items`, `get_item`, `delete_item`) filtram explicitamente por `Item.owner_id == owner_id` na query SQL. Quando um item existe mas pertence a outro usuário, o retorno público é idêntico ao de um item inexistente (`404 Not Found` com `detail="Resource not found."`), impedindo enumeração de UUIDs.
- **Paginação Limitada:** `GET /api/v1/items` impõe `Query(ge=1, le=100)` em `limit` (padrão `20`) e `Query(ge=0)` em `offset` (padrão `0`). Valores fora do intervalo geram `422` RFC 7807 sanitizado (`detail="Request validation failed."` com `loc` apenas).

---

## Decisões e Trade-offs

- **Filtro por `owner_id` na query vs check em memória:** acoplar `Item.owner_id == owner_id` diretamente no `SELECT`/`DELETE` garante isolamento na camada SQL; devolver `404` uniforme em vez de `403` evita confirmar existência de UUIDs alheios, mantendo o evento `authz.idor_not_found` nos logs para diagnóstico operacional.
- **Paginação `limit`/`offset` limitada (`1..100`):** simples e sem estado para coleções pequenas/médias sob OWASP API4; em cenários de alto volume por titular, o próximo passo é trocar por cursor/keyset pagination mantendo as mesmas dependências de auth e erro.

---

## Logs Estruturados e Sanitização de Erros

Eventos emitidos em JSON com `request_id` correlacionado:

- `items.created`: emitido em `create_item` (`item_id`, `owner_id`).
- `items.deleted`: emitido em `delete_item` (`item_id`, `owner_id`).
- `authz.idor_not_found`: emitido em `get_item` (`WARNING`) antes de levantar `NotFoundError(f"Item {item_id} not found for owner {owner_id}.")`.

**Tratamento de erros (`src/app/errors.py`):**
- Título inválido (`""`, espaços apenas ou `> 200` chars via `StringConstraints`) gera `422` RFC 7807 sanitizado (`detail="Request validation failed."` com `loc` apenas), registrando os detalhes técnicos internamente (`http.validation_error`).
- Acesso cruzado ou item ausente levanta `NotFoundError` (`404`), registrando `item_id` e `owner_id` no log interno e retornando apenas `"Resource not found."`.
