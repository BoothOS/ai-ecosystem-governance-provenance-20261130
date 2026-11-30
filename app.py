"""Synthetic, non-sensitive order arithmetic specimen."""
from dataclasses import dataclass

@dataclass(frozen=True)
class Order:
    order_id: str
    quantity: int
    unit_pence: int

def total_pence(orders):
    seen = set()
    total = 0
    for order in orders:
        if not order.order_id or order.order_id in seen:
            raise ValueError("invalid or duplicate order id")
        if order.quantity <= 0 or order.unit_pence < 0:
            raise ValueError("invalid amount")
        seen.add(order.order_id)
        total += order.quantity * order.unit_pence
    return total

def sample():
    return [Order("A", 2, 350), Order("B", 1, 720), Order("C", 1, 575)]
