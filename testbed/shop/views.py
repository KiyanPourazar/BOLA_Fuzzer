from drf_spectacular.utils import OpenApiParameter, extend_schema
from rest_framework import generics
from rest_framework.exceptions import PermissionDenied
from rest_framework.response import Response
from rest_framework.views import APIView
from django.shortcuts import get_object_or_404

from .models import Document, Order, Profile, Receipt, Shipment
from .permissions import IsOwner
from .serializers import (
    DocumentSerializer,
    InvoiceRequestSerializer,
    InvoiceSerializer,
    OrderSerializer,
    ProfileSerializer,
    ReceiptSerializer,
    ShipmentEnvelopeSerializer,
    ShipmentListSerializer,
)


def _fake(view):
    """True while drf-spectacular generates the schema (no real request.user)."""
    return getattr(view, "swagger_fake_view", False)


# ---------------------------------------------------------------- orders
class OrderListCreateView(generics.ListCreateAPIView):
    """Own orders only (safe)."""

    serializer_class = OrderSerializer

    def get_queryset(self):
        if _fake(self):
            return Order.objects.none()
        return Order.objects.filter(owner=self.request.user)

    def perform_create(self, serializer):
        serializer.save(owner=self.request.user)


class OrderDetailVulnerableView(generics.RetrieveUpdateAPIView):
    """VULNERABLE (BOLA): any authenticated user can read/modify any order by id."""

    queryset = Order.objects.all()
    serializer_class = OrderSerializer


class OrderDetailSecureView(generics.RetrieveAPIView):
    """SECURE: queryset filtered by owner -> other users get 404."""

    serializer_class = OrderSerializer

    def get_queryset(self):
        if _fake(self):
            return Order.objects.none()
        return Order.objects.filter(owner=self.request.user)


# -------------------------------------------------------------- profiles
class ProfileDetailVulnerableView(generics.RetrieveAPIView):
    """VULNERABLE (BOLA): any profile readable by sequential id."""

    queryset = Profile.objects.all()
    serializer_class = ProfileSerializer


# -------------------------------------------------------------- invoices
class InvoiceView(APIView):
    """VULNERABLE (BOLA via request body): order_id in JSON body is not ownership-checked."""

    @extend_schema(request=InvoiceRequestSerializer, responses=InvoiceSerializer)
    def post(self, request):
        req = InvoiceRequestSerializer(data=request.data)
        req.is_valid(raise_exception=True)
        order = get_object_or_404(Order, pk=req.validated_data["order_id"])
        data = {
            "order_id": order.id,
            "item": order.item,
            "amount": order.amount,
            "billing_address": order.shipping_address,
            "issued_to": order.owner.username,
        }
        return Response(InvoiceSerializer(data).data)


# ------------------------------------------------------------- documents
class DocumentListCreateView(generics.ListCreateAPIView):
    serializer_class = DocumentSerializer

    def get_queryset(self):
        if _fake(self):
            return Document.objects.none()
        return Document.objects.filter(owner=self.request.user)

    def perform_create(self, serializer):
        serializer.save(owner=self.request.user)


class DocumentDetailView(generics.RetrieveAPIView):
    """SECURE: UUID ids + explicit ownership check -> other users get 403."""

    queryset = Document.objects.all()
    serializer_class = DocumentSerializer
    permission_classes = [*generics.RetrieveAPIView.permission_classes, IsOwner]


# ----------------------------------------------------- scenario A: no list
class ReceiptDetailVulnerableView(generics.RetrieveAPIView):
    """VULNERABLE (BOLA, no list endpoint): ownership cannot be discovered from a collection."""

    queryset = Receipt.objects.all()
    serializer_class = ReceiptSerializer


# ------------------------------------------------- scenario B: nested ids
_USER_ID = OpenApiParameter("user_id", int, OpenApiParameter.PATH)


class NestedOrderListView(generics.ListAPIView):
    """SECURE: user_id in the path must equal the caller, else 403."""

    serializer_class = OrderSerializer

    @extend_schema(parameters=[_USER_ID])
    def get(self, request, *args, **kwargs):
        return super().get(request, *args, **kwargs)

    def get_queryset(self):
        if _fake(self):
            return Order.objects.none()
        if self.kwargs["user_id"] != self.request.user.id:
            raise PermissionDenied("Not your user_id.")
        return Order.objects.filter(owner=self.request.user)


class NestedOrderDetailView(generics.RetrieveAPIView):
    """VULNERABLE (partial check): user_id is verified, but order_id is NOT
    checked against that user -> /users/<my_id>/orders/<someone_elses_order>/ leaks."""

    queryset = Order.objects.all()
    serializer_class = OrderSerializer
    lookup_url_kwarg = "order_id"

    @extend_schema(parameters=[_USER_ID])
    def get(self, request, *args, **kwargs):
        return super().get(request, *args, **kwargs)

    def get_object(self):
        if self.kwargs["user_id"] != self.request.user.id:
            raise PermissionDenied("Not your user_id.")
        return get_object_or_404(Order, pk=self.kwargs["order_id"])


# ----------------------------------------- scenario C: wrapped, no echoed id
class ShipmentListView(generics.ListAPIView):
    """Own shipments only (plain list WITH ids, so ownership is discoverable)."""

    serializer_class = ShipmentListSerializer

    def get_queryset(self):
        if _fake(self):
            return Shipment.objects.none()
        return Shipment.objects.filter(owner=self.request.user)


class ShipmentDetailVulnerableView(APIView):
    """VULNERABLE (BOLA): no ownership check, and the body is wrapped as
    {"status": "ok", "data": {...}} WITHOUT an `id` field."""

    @extend_schema(
        parameters=[OpenApiParameter("pk", int, OpenApiParameter.PATH)],
        responses=ShipmentEnvelopeSerializer,
    )
    def get(self, request, pk):
        sh = get_object_or_404(Shipment, pk=pk)
        return Response(
            {
                "status": "ok",
                "data": {
                    "tracking_code": sh.tracking_code,
                    "destination": sh.destination,
                    "status": sh.status,
                    "owner": sh.owner_id,
                },
            }
        )
