from django.core.management.base import BaseCommand
from django.contrib.auth.hashers import make_password
from app.models import Users


class Command(BaseCommand):
    help = "Hash existing plaintext passwords in the Users table."

    def handle(self, *args, **kwargs):

        updated = 0

        for user in Users.objects.all():

            if user.password and not user.password.startswith("pbkdf2_"):

                user.password = make_password(user.password)

                # prevent double hashing from save()
                Users.objects.filter(pk=user.pk).update(
                    password=user.password
                )

                updated += 1

        self.stdout.write(
            self.style.SUCCESS(
                f"Updated {updated} password(s)."
            )
        )