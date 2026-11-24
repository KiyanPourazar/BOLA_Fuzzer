from rest_framework import serializers

from .models import Document, Order, Profile, Receipt, Shipment


class OrderSerializer(serializers.ModelSerializer):
    class Meta:
        model = Order
        fields = ["id", "owner", "item", "amount", "shipping_address", "created_at"]
        read_only_fields = ["id", "owner", "created_at"]


class ProfileSerializer(serializers.ModelSerializer):
    class Meta:
        model = Profile
        fields = ["id", "owner", "full_name", "phone", "address"]
        read_only_fields = ["id", "owner"]


class DocumentSerializer(serializers.ModelSerializer):
    class Meta:
        model = Document
        fields = ["id", "owner", "title", "content"]
        read_only_fields = ["id", "owner"]


class InvoiceRequestSerializer(serializers.Serializer):
    order_id = serializers.IntegerField()


class InvoiceSerializer(serializers.Serializer):
    order_id = serializers.IntegerField()
    item = serializers.CharField()
    amount = serializers.DecimalField(max_digits=10, decimal_places=2)
    billing_address = serializers.CharField()
    issued_to = serializers.CharField()


class ReceiptSerializer(serializers.ModelSerializer):
    class Meta:
        model = Receipt
        fields = ["id", "owner", "total", "note"]
        read_only_fields = fields


class ShipmentListSerializer(serializers.ModelSerializer):
    class Meta:
        model = Shipment
        fields = ["id", "tracking_code", "status"]
        read_only_fields = fields


class ShipmentDataSerializer(serializers.Serializer):
    tracking_code = serializers.CharField()
    destination = serializers.CharField()
    status = serializers.CharField()
    owner = serializers.IntegerField()


class ShipmentEnvelopeSerializer(serializers.Serializer):
    status = serializers.CharField()
    data = ShipmentDataSerializer()
