from django.db import models
from django.contrib.auth.models import AbstractUser


# =========================
# USERS (AUTH SYSTEM)
# =========================
class Users(AbstractUser):
    policeid = models.IntegerField(null=True, blank=True)
    rank = models.CharField(max_length=50, null=True, blank=True)

    state = models.CharField(max_length=50, null=True, blank=True)
    city = models.CharField(max_length=50, null=True, blank=True)
    station = models.CharField(max_length=50, null=True, blank=True)
    
    def __str__(self):
        return self.username


class ReportStatus(models.TextChoices):
    PENDING = 'Pending', 'Pending'
    ASSIGNED = 'Assigned', 'Assigned'
    TAKEN = 'Taken', 'Taken'
    RESOLVED = 'Resolved', 'Resolved'


# =========================
# REPORTS
# =========================
class Reports(models.Model):
    regionname = models.CharField(max_length=100)
    crimetype = models.CharField(max_length=100)

    description = models.TextField(blank=True)
    status = models.CharField(
        max_length=50,
        choices=ReportStatus.choices,
        default=ReportStatus.PENDING,
    )

    reportdate = models.DateTimeField(auto_now_add=True)
    casedate = models.DateField(null=True, blank=True)

    assignedpolice = models.ForeignKey(
        Users,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='assigned_cases'
    )
    assigned_by = models.ForeignKey(
        Users,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='delegated_cases'
    )

    def __str__(self):
        return f"{self.crimetype} - {self.regionname}"


# =========================
# EVIDENCE (IMAGES)
# =========================
class EvidentImages(models.Model):
    report = models.ForeignKey(
        Reports,
        on_delete=models.CASCADE,
        related_name='images'
    )
    image = models.ImageField(upload_to='evidence/images/')

    def __str__(self):
        return f"Image for Report {self.report.id}"


# =========================
# EVIDENCE (VIDEOS)
# =========================
class EvidentVideos(models.Model):
    report = models.ForeignKey(
        Reports,
        on_delete=models.CASCADE,
        related_name='videos'
    )
    video = models.FileField(upload_to='evidence/videos/')

    def __str__(self):
        return f"Video for Report {self.report.id}"


# =========================
# CASE REPORTS
# =========================
class CaseReports(models.Model):
    report = models.OneToOneField(
        Reports,
        on_delete=models.CASCADE,
        related_name='case_details'
    )

    state = models.CharField(max_length=50)
    city = models.CharField(max_length=50)
    station = models.CharField(max_length=50)

    suspects = models.TextField(blank=True)
    culprit = models.CharField(max_length=100, blank=True)

    casedescription = models.TextField(blank=True)

    officer = models.ForeignKey(
        Users,
        on_delete=models.SET_NULL,
        null=True,
        related_name='handled_cases'
    )

    chiefofficer = models.ForeignKey(
        Users,
        on_delete=models.SET_NULL,
        null=True,
        related_name='supervised_cases'
    )

    reportdate = models.DateTimeField(auto_now_add=True)
    confirmed = models.BooleanField(default=False)

    def __str__(self):
        return f"Case for Report {self.report.id}"


# =========================
# REGION CHANGE REQUEST
# =========================
class RegionChangeRequests(models.Model):
    user = models.ForeignKey(Users, on_delete=models.CASCADE)

    current_state = models.CharField(max_length=50)
    current_city = models.CharField(max_length=50)
    current_station = models.CharField(max_length=50)

    new_state = models.CharField(max_length=50)
    new_city = models.CharField(max_length=50)
    new_station = models.CharField(max_length=50)

    status = models.CharField(
        max_length=20,
        choices=[
            ('Pending', 'Pending'),
            ('Approved', 'Approved'),
            ('Rejected', 'Rejected')
        ],
        default='Pending'
    )

    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.user.username} region change"


# =========================
# RANK CHANGE REQUEST
# =========================
class RankChangeRequests(models.Model):
    user = models.ForeignKey(Users, on_delete=models.CASCADE)

    current_rank = models.CharField(max_length=50)
    requested_rank = models.CharField(max_length=50)

    status = models.CharField(
        max_length=20,
        choices=[
            ('Pending', 'Pending'),
            ('Approved', 'Approved'),
            ('Rejected', 'Rejected')
        ],
        default='Pending'
    )

    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.user.username} rank change"


# =========================
# FEEDBACK
# =========================
class Feedback(models.Model):
    name = models.CharField(max_length=100)
    email = models.EmailField()
    message = models.TextField()
    resolved = models.BooleanField(default=False)

    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return self.name


# =========================
# AUDIT LOG
# =========================
class AuditLog(models.Model):
    actor = models.ForeignKey(
        Users,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='audit_logs',
    )
    action = models.CharField(max_length=100)
    target_type = models.CharField(max_length=100, blank=True)
    target_id = models.IntegerField(null=True, blank=True)
    details = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        actor_name = self.actor.username if self.actor else 'anonymous'
        return f"{actor_name}: {self.action}"