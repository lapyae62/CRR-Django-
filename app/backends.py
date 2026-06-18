from django.contrib.auth.backends import ModelBackend
from app.models import Users


class CustomAuthBackend(ModelBackend):

    def authenticate(self, request, username=None, password=None, **kwargs):
        try:
            user = Users.objects.get(username=username)

            if user.check_password(password):
                return user

        except Users.DoesNotExist:
            return None

        return None

    def get_user(self, user_id):
        try:
            return Users.objects.get(pk=user_id)
        except Users.DoesNotExist:
            return None