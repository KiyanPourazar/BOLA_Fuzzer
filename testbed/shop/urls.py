from django.urls import path
from rest_framework.authtoken.views import obtain_auth_token

from . import views

urlpatterns = [
    path("auth/login/", obtain_auth_token, name="login"),
    # baseline scenarios
    path("orders/", views.OrderListCreateView.as_view()),
    path("orders/<int:pk>/", views.OrderDetailVulnerableView.as_view()),
    path("v2/orders/<int:pk>/", views.OrderDetailSecureView.as_view()),
    path("profiles/<int:pk>/", views.ProfileDetailVulnerableView.as_view()),
    path("invoices/", views.InvoiceView.as_view()),
    path("documents/", views.DocumentListCreateView.as_view()),
    path("documents/<uuid:pk>/", views.DocumentDetailView.as_view()),
    # scenario A: item endpoint without a list endpoint
    path("receipts/<int:pk>/", views.ReceiptDetailVulnerableView.as_view()),
    # scenario B: nested resource, partial ownership check
    path("users/<int:user_id>/orders/", views.NestedOrderListView.as_view()),
    path("users/<int:user_id>/orders/<int:order_id>/", views.NestedOrderDetailView.as_view()),
    # scenario C: wrapped response without echoed id
    path("shipments/", views.ShipmentListView.as_view()),
    path("shipments/<int:pk>/", views.ShipmentDetailVulnerableView.as_view()),
]
