from __future__ import annotations

import logging
from typing import TYPE_CHECKING
from uuid import UUID

from sqlalchemy import select

from app.errors import NotFoundError, ValidationDomainError
from app.items.models import Item

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession

logger = logging.getLogger(__name__)

_MAX_TITLE_CHARS = 200


async def create_item(db: AsyncSession, *, owner_id: UUID, title: str) -> Item:
    """Create an item owned by the authenticated user."""
    cleaned = title.strip()
    if not cleaned or len(cleaned) > _MAX_TITLE_CHARS:
        msg = (
            f"Item title length is {len(cleaned)} chars for input {title!r}; "
            f"expected 1..{_MAX_TITLE_CHARS} characters."
        )
        raise ValidationDomainError(msg, public_detail="Invalid item title.")

    item = Item(owner_id=owner_id, title=cleaned)
    db.add(item)
    await db.commit()
    await db.refresh(item)
    logger.info(
        "Item created",
        extra={"event": "items.created", "item_id": str(item.id), "owner_id": str(owner_id)},
    )
    return item


async def list_items(
    db: AsyncSession,
    *,
    owner_id: UUID,
    limit: int = 20,
    offset: int = 0,
) -> list[Item]:
    """List items belonging to the authenticated owner with bounded pagination."""
    stmt = (
        select(Item)
        .where(Item.owner_id == owner_id)
        .order_by(Item.created_at.asc())
        .limit(limit)
        .offset(offset)
    )
    result = await db.execute(stmt)
    return list(result.scalars().all())


async def get_item(db: AsyncSession, *, owner_id: UUID, item_id: UUID) -> Item:
    """Fetch a single item enforcing owner_id isolation (Anti-IDOR)."""
    stmt = select(Item).where(Item.id == item_id, Item.owner_id == owner_id)
    result = await db.execute(stmt)
    item = result.scalar_one_or_none()
    if item is None:
        logger.warning(
            "Item not found or denied by ownership isolation",
            extra={
                "event": "authz.idor_not_found",
                "item_id": str(item_id),
                "owner_id": str(owner_id),
            },
        )
        raise NotFoundError(f"Item {item_id} not found for owner {owner_id}.")
    return item


async def delete_item(db: AsyncSession, *, owner_id: UUID, item_id: UUID) -> None:
    """Delete an item enforcing owner_id isolation (Anti-IDOR)."""
    item = await get_item(db, owner_id=owner_id, item_id=item_id)
    await db.delete(item)
    await db.commit()
    logger.info(
        "Item deleted",
        extra={"event": "items.deleted", "item_id": str(item_id), "owner_id": str(owner_id)},
    )
