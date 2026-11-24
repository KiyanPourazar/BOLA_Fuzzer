from django.contrib.auth import get_user_model
from rest_framework.authtoken.models import Token
from rest_framework.test import APITestCase

from .models import Document, Order, Profile


class _Base(APITestCase):
    @classmethod
    def setUpTestData(cls):
        User = get_user_model()
        cls.alice = User.objects.create_user("alice", password="x")
        cls.bob = User.objects.create_user("bob", password="x")
        cls.t_alice = Token.objects.create(user=cls.alice)
        cls.t_bob = Token.objects.create(user=cls.bob)
        cls.a_order = Order.objects.create(owner=cls.alice, item="Laptop", amount="10", shipping_address="A")
        cls.b_order = Order.objects.create(owner=cls.bob, item="Phone", amount="5", shipping_address="B")
        cls.a_profile = Profile.objects.create(owner=cls.alice, full_name="A", phone="1", address="A")
        cls.a_doc = Document.objects.create(owner=cls.alice, title="t", content="c")

    def as_user(self, token):
        self.client.credentials(HTTP_AUTHORIZATION=f"Token {token.key}")


class BolaTestbedTests(_Base):
    def test_requires_auth(self):
        self.assertEqual(self.client.get(f"/api/orders/{self.a_order.id}/").status_code, 401)

    def test_order_get_is_vulnerable(self):
        self.as_user(self.t_bob)
        r = self.client.get(f"/api/orders/{self.a_order.id}/")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.data["owner"], self.alice.id)

    def test_order_patch_is_vulnerable(self):
        self.as_user(self.t_bob)
        r = self.client.patch(f"/api/orders/{self.a_order.id}/", {"item": "Hacked"}, format="json")
        self.assertEqual(r.status_code, 200)

    def test_profile_is_vulnerable(self):
        self.as_user(self.t_bob)
        self.assertEqual(self.client.get(f"/api/profiles/{self.a_profile.id}/").status_code, 200)

    def test_invoice_body_id_is_vulnerable(self):
        self.as_user(self.t_bob)
        r = self.client.post("/api/invoices/", {"order_id": self.a_order.id}, format="json")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.data["issued_to"], "alice")

    def test_secure_order_returns_404(self):
        self.as_user(self.t_bob)
        self.assertEqual(self.client.get(f"/api/v2/orders/{self.a_order.id}/").status_code, 404)

    def test_secure_order_owner_ok(self):
        self.as_user(self.t_alice)
        self.assertEqual(self.client.get(f"/api/v2/orders/{self.a_order.id}/").status_code, 200)

    def test_document_returns_403_for_non_owner(self):
        self.as_user(self.t_bob)
        self.assertEqual(self.client.get(f"/api/documents/{self.a_doc.id}/").status_code, 403)

    def test_order_list_only_own(self):
        self.as_user(self.t_bob)
        ids = [o["id"] for o in self.client.get("/api/orders/").data]
        self.assertEqual(ids, [self.b_order.id])

    def test_openapi_schema_generates(self):
        r = self.client.get("/api/schema/")
        self.assertEqual(r.status_code, 200)


class HardScenarioTests(_Base):
    """Scenarios A (no list), B (nested), C (wrapped body without id)."""

    @classmethod
    def setUpTestData(cls):
        super().setUpTestData()
        from .models import Receipt, Shipment

        cls.a_receipt = Receipt.objects.create(owner=cls.alice, total="10", note="r")
        cls.a_ship = Shipment.objects.create(owner=cls.alice, tracking_code="T1", destination="X")
        cls.b_ship = Shipment.objects.create(owner=cls.bob, tracking_code="T2", destination="Y")

    # A
    def test_receipt_is_vulnerable_and_has_no_list(self):
        self.as_user(self.t_bob)
        self.assertEqual(self.client.get(f"/api/receipts/{self.a_receipt.id}/").status_code, 200)
        self.assertIn(self.client.get("/api/receipts/").status_code, (404, 405))

    # B
    def test_nested_item_is_vulnerable_with_own_user_id(self):
        self.as_user(self.t_bob)
        r = self.client.get(f"/api/users/{self.bob.id}/orders/{self.a_order.id}/")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.data["owner"], self.alice.id)

    def test_nested_item_blocks_foreign_user_id(self):
        self.as_user(self.t_bob)
        r = self.client.get(f"/api/users/{self.alice.id}/orders/{self.a_order.id}/")
        self.assertEqual(r.status_code, 403)

    def test_nested_list_is_secure(self):
        self.as_user(self.t_bob)
        self.assertEqual(self.client.get(f"/api/users/{self.alice.id}/orders/").status_code, 403)
        ids = [o["id"] for o in self.client.get(f"/api/users/{self.bob.id}/orders/").data]
        self.assertEqual(ids, [self.b_order.id])

    # C
    def test_shipment_leak_without_echoed_id(self):
        self.as_user(self.t_bob)
        r = self.client.get(f"/api/shipments/{self.a_ship.id}/")
        self.assertEqual(r.status_code, 200)
        self.assertNotIn("id", r.data)
        self.assertNotIn("id", r.data["data"])
        self.assertEqual(r.data["data"]["owner"], self.alice.id)

    def test_shipment_list_has_ids_and_only_own(self):
        self.as_user(self.t_bob)
        ids = [s["id"] for s in self.client.get("/api/shipments/").data]
        self.assertEqual(ids, [self.b_ship.id])
