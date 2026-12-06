from __future__ import annotations

from typing import TYPE_CHECKING
from uuid import UUID

from sqlalchemy import select

from app.errors import NotFoundError, ValidationDomainError
from app.items.models import Item

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession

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
        raise NotFoundError(f"Item {item_id} not found for owner {owner_id}.")
    return item


async def delete_item(db: AsyncSession, *, owner_id: UUID, item_id: UUID) -> None:
    """Delete an item enforcing owner_id isolation (Anti-IDOR)."""
    item = await get_item(db, owner_id=owner_id, item_id=item_id)
    await db.delete(item)
    await db.commit()
