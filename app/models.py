import uuid
from django.db import models
from django.contrib.auth.models import AbstractUser


class DutyStatus(models.TextChoices):
    ON_DUTY = 'On Duty', 'On Duty'
    ON_PATROL = 'On Patrol', 'On Patrol'
    OFF_DUTY = 'Off Duty', 'Off Duty'


# =========================
# USERS (AUTH SYSTEM)
# =========================
class Users(AbstractUser):
    policeid = models.IntegerField(null=True, blank=True)
    rank = models.CharField(max_length=50, null=True, blank=True)

    state = models.CharField(max_length=50, null=True, blank=True)
    city = models.CharField(max_length=50, null=True, blank=True)
    station = models.CharField(max_length=50, null=True, blank=True)
    duty_status = models.CharField(
        max_length=20,
        choices=DutyStatus.choices,
        default=DutyStatus.ON_DUTY,
    )

    totp_enabled = models.BooleanField(default=False)
    totp_secret = models.CharField(max_length=64, blank=True)
    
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
    tracking_code = models.CharField(max_length=16, unique=True, null=True, blank=True)
    regionname = models.CharField(max_length=100, db_index=True)
    crimetype = models.CharField(max_length=100)

    description = models.TextField(blank=True)
    status = models.CharField(
        max_length=50,
        choices=ReportStatus.choices,
        default=ReportStatus.PENDING,
        db_index=True,
    )

    reportdate = models.DateTimeField(auto_now_add=True, db_index=True)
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

    def save(self, *args, **kwargs):
        if not self.tracking_code:
            self.tracking_code = f"CRR-{uuid.uuid4().hex[:8].upper()}"
        super().save(*args, **kwargs)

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
    escalated = models.BooleanField(default=False)
    escalation_reason = models.TextField(blank=True)

    def __str__(self):
        return f"Case for Report {self.report.id}"


class CaseNote(models.Model):
    case = models.ForeignKey(
        CaseReports,
        on_delete=models.CASCADE,
        related_name='notes',
    )
    author = models.ForeignKey(
        Users,
        on_delete=models.SET_NULL,
        null=True,
        related_name='case_notes',
    )
    note = models.TextField()
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['created_at']

    def __str__(self):
        return f"Note on Case {self.case_id}"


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
    action = models.CharField(max_length=100, db_index=True)
    target_type = models.CharField(max_length=100, blank=True)
    target_id = models.IntegerField(null=True, blank=True)
    details = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        actor_name = self.actor.username if self.actor else 'anonymous'
        return f"{actor_name}: {self.action}"


# =========================
# NOTIFICATIONS
# =========================
class Notification(models.Model):
    recipient = models.ForeignKey(
        Users,
        on_delete=models.CASCADE,
        related_name='notifications',
    )
    title = models.CharField(max_length=150)
    message = models.TextField()
    link = models.CharField(max_length=255, blank=True)
    is_read = models.BooleanField(default=False, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        return f"{self.recipient.username}: {self.title}"


# =========================
# USER SESSIONS (DEVICES)
# =========================
class UserSession(models.Model):
    user = models.ForeignKey(
        Users,
        on_delete=models.CASCADE,
        related_name='sessions',
    )
    session_key = models.CharField(max_length=64, db_index=True)
    device_name = models.CharField(max_length=120, default='Unknown Device')
    user_agent = models.CharField(max_length=300, blank=True, default='')
    ip_address = models.CharField(max_length=64, blank=True, default='')
    created_at = models.DateTimeField(auto_now_add=True)
    last_active = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-last_active']

    def __str__(self):
        return f"{self.user.username} - {self.device_name}"
