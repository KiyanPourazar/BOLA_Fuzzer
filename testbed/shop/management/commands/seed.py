from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand
from rest_framework.authtoken.models import Token

from shop.models import Document, Order, Profile, Receipt, Shipment

USERS = {
    "alice": {
        "password": "alice-pass-123",
        "full_name": "Alice Example",
        "phone": "+98-912-000-0001",
        "address": "1 Alice St, Tehran",
        "orders": [("Laptop", "1200.00"), ("Mouse", "25.00"), ("Monitor", "300.00")],
        "doc": ("Alice private note", "Alice's secret content"),
        "receipts": [("1200.00", "Alice receipt A"), ("25.00", "Alice receipt B")],
        "shipments": [("ALC-TRK-001", "Tehran"), ("ALC-TRK-002", "Isfahan")],
    },
    "bob": {
        "password": "bob-pass-123",
        "full_name": "Bob Example",
        "phone": "+98-912-000-0002",
        "address": "2 Bob Ave, Tehran",
        "orders": [("Phone", "800.00"), ("Case", "15.00"), ("Charger", "30.00")],
        "doc": ("Bob private note", "Bob's secret content"),
        "receipts": [("800.00", "Bob receipt A"), ("15.00", "Bob receipt B")],
        "shipments": [("BOB-TRK-001", "Shiraz"), ("BOB-TRK-002", "Tabriz")],
    },
}


class Command(BaseCommand):
    help = "Seed two users (alice, bob) with orders, profiles, documents, receipts and shipments."

    def handle(self, *args, **opts):
        User = get_user_model()
        if Order.objects.exists():
            self.stdout.write("Data already seeded - skipping. Delete db.sqlite3 to reseed.")
            return
        for username, d in USERS.items():
            user = User.objects.create_user(username=username, password=d["password"])
            token, _ = Token.objects.get_or_create(user=user)
            Profile.objects.create(
                owner=user, full_name=d["full_name"], phone=d["phone"], address=d["address"]
            )
            for item, amount in d["orders"]:
                Order.objects.create(
                    owner=user, item=item, amount=amount, shipping_address=d["address"]
                )
            Document.objects.create(owner=user, title=d["doc"][0], content=d["doc"][1])
            for total, note in d["receipts"]:
                Receipt.objects.create(owner=user, total=total, note=note)
            for code, dest in d["shipments"]:
                Shipment.objects.create(owner=user, tracking_code=code, destination=dest)
            self.stdout.write(
                f"{username}: id={user.id} password={d['password']} token={token.key}"
            )
