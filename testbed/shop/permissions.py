from rest_framework.permissions import BasePermission


class IsOwner(BasePermission):
    """Object-level check used by the SECURE document endpoint (returns 403)."""

    def has_object_permission(self, request, view, obj):
        return obj.owner_id == request.user.id
