from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query, status
from pydantic import BaseModel, ConfigDict, StringConstraints

from app.auth.guards import CurrentUserDep, require_csrf
from app.db import SessionDep
from app.items import service


class CreateItemRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    title: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]


class ItemResponse(BaseModel):
    model_config = ConfigDict(frozen=True, from_attributes=True)

    id: UUID
    owner_id: UUID
    title: str


items_router = APIRouter(prefix="/api/v1/items", tags=["items"])


@items_router.post(
    "",
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_csrf)],
)
async def create_item(
    data: CreateItemRequest,
    current_user: CurrentUserDep,
    db_session: SessionDep,
) -> ItemResponse:
    item = await service.create_item(db_session, owner_id=current_user.id, title=data.title)
    return ItemResponse.model_validate(item)


@items_router.get("")
async def list_own_items(
    current_user: CurrentUserDep,
    db_session: SessionDep,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[ItemResponse]:
    items = await service.list_items(
        db_session,
        owner_id=current_user.id,
        limit=limit,
        offset=offset,
    )
    return [ItemResponse.model_validate(item) for item in items]


@items_router.get("/{item_id}")
async def retrieve_item(
    item_id: UUID,
    current_user: CurrentUserDep,
    db_session: SessionDep,
) -> ItemResponse:
    item = await service.get_item(db_session, owner_id=current_user.id, item_id=item_id)
    return ItemResponse.model_validate(item)


@items_router.delete(
    "/{item_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(require_csrf)],
)
async def remove_item(
    item_id: UUID,
    current_user: CurrentUserDep,
    db_session: SessionDep,
) -> None:
    await service.delete_item(db_session, owner_id=current_user.id, item_id=item_id)
