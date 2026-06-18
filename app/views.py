"""
Definition of views.
"""

from datetime import datetime

from django import forms
from django.contrib import messages
from django.contrib.auth import authenticate, login
from django.contrib.auth.decorators import login_required
from django.contrib.auth.forms import AuthenticationForm
from django.contrib.auth.views import LoginView
from django.core.exceptions import ValidationError
from django.db import IntegrityError, transaction
from django.http import HttpRequest
from django.shortcuts import get_object_or_404, redirect, render
from django.utils.timezone import now
from django.views.decorators.http import require_POST, require_http_methods
from django.core.files.storage import default_storage

from app.decorators import session_role_required
from app.models import (
    CaseReports,
    EvidentImages,
    EvidentVideos,
    RankChangeRequests,
    RegionChangeRequests,
    Reports,
    Users,
)
from app.utils.upload_validators import (
    validate_file,
    validate_total_size,
)
from django.core.exceptions import ValidationError

@login_required
@session_role_required(['Admin', 'Superintendent', 'Director General'])
def review_rank_changes_admin(request):
    requests = RankChangeRequests.objects.filter(confirmation='accepted')

    if request.method == 'POST':
        request_id = request.POST.get('request_id')
        action = request.POST.get('action')

        req = get_object_or_404(RankChangeRequests, id=request_id)

        if action == 'apply':
            user = Users.objects.get(id=req.userid)
            user.rank = req.updaterank
            user.save()

            req.delete()

            messages.success(request, f'Rank updated for {user.username}.')

        elif action == 'reject':
            req.delete()
            messages.warning(request, 'Request rejected.')

        return redirect('admin_requests')

    return render(request, 'app/admin_requests.html', {
        'requests': requests
    })

@login_required
@session_role_required(['Admin', 'Superintendent', 'Director General'])
def review_region_changes_admin(request):
    if request.method == 'POST':
        request_id = request.POST.get('request_id')
        action = request.POST.get('action')

        req = get_object_or_404(RegionChangeRequests, id=request_id)

        if action == 'apply':
            try:
                state, city, station = [
                    x.strip() for x in req.updatelocation.split(',')
                ]

                user = Users.objects.get(id=req.userid)

                user.state = state
                user.city = city
                user.station = station
                user.save()

                req.delete()

                messages.success(request, 'Region updated successfully.')

            except Exception as e:
                messages.error(request, str(e))

        elif action == 'reject':
            req.delete()
            messages.info(request, 'Request rejected.')

        return redirect('admin_requests')

    region_requests = RegionChangeRequests.objects.filter(
        confirmation='accepted'
    )

    return render(request, 'app/admin_requests.html', {
        'region_requests': region_requests
    })

@login_required
def request_region_change(request):
    if request.method == 'POST':
        user = request.user

        state = request.POST.get('state')
        city = request.POST.get('city')
        station = request.POST.get('station')

        RegionChangeRequests.objects.create(
            user=user,
            current_state=user.state,
            current_city=user.city,
            current_station=user.station,
            new_state=state,
            new_city=city,
            new_station=station,
            status='Pending'
        )

        messages.success(request, 'Region change request submitted.')

    return redirect('user_profile1')

@login_required
def request_rank_change(request):
    if request.method == 'POST':
        user = request.user
        new_rank = request.POST.get('new_rank')

        RankChangeRequests.objects.create(
            user=user,
            current_rank=user.rank,
            requested_rank=new_rank,
            status='Pending'
        )

        messages.success(request, 'Rank change request submitted.')

    return redirect('user_profile1')

@login_required
def user_profile1(request):
    return render(request, 'app/user_profile1.html', {
        'user': request.user
    })

@login_required
def user_profile(request):
    return render(request, 'app/user_profile.html', {
        'user': request.user
    })

@login_required
def update_case(request, case_id):
    case = get_object_or_404(
        CaseReports,
        id=case_id,
        officer=request.user
    )

    if request.method == 'POST':
        files = request.FILES.getlist('evidence_files')

        accepted = []
        rejected = []

        if files:
            try:
                validate_total_size(files, max_mb=50)
            except ValidationError as e:
                messages.error(request, str(e))
                return redirect('manage_cases')

            for f in files:
                try:
                    mime = validate_file(f)
                    accepted.append((f, mime))
                except ValidationError as e:
                    rejected.append(str(e))

        saved_file_paths = []  # track storage paths to clean up on rollback

        try:
            with transaction.atomic():
                case.suspects = request.POST.get('suspects')
                case.culprit = request.POST.get('culprit')
                case.casedescription = request.POST.get('casedescription')
                case.confirmed = request.POST.get('confirm')
                case.save()

                report = case.report

                for f, mime in accepted:
                    if mime.startswith('image/'):
                        inst = EvidentImages(image=f, report=report)
                        inst.save()
                        # the FileField saved the file; record its storage path
                        if inst.image and inst.image.name:
                            saved_file_paths.append(inst.image.name)
                    elif mime.startswith('video/'):
                        inst = EvidentVideos(video=f, report=report)
                        inst.save()
                        if inst.video and inst.video.name:
                            saved_file_paths.append(inst.video.name)
        except Exception as exc:
            # transaction was rolled back; delete any files that were uploaded to storage
            for path in saved_file_paths:
                try:
                    default_storage.delete(path)
                except Exception:
                    pass
            messages.error(request, "Update failed; changes were rolled back.")
            return redirect('manage_cases')
        for msg in rejected:
            messages.warning(request, msg)

        messages.success(
            request,
            f"{len(accepted)} file(s) uploaded successfully."
        )

        return redirect('manage_cases')

    return render(request, 'app/update_case.html', {'case': case})


@login_required
@require_POST
def take_case(request):
    user = request.user
    report_id = request.POST.get('report_id')

    try:
        report = Reports.objects.get(id=report_id)

        CaseReports.objects.create(
            report=report,
            state=user.state,
            city=user.city,
            station=user.station,
            officer=user,
            casedescription=report.description,
            confirmed=False
        )

        report.status = 'Taken'
        report.save()

    except Reports.DoesNotExist:
        messages.error(request, 'Unable to take case.')

    return redirect('assigned_cases')

@login_required
def manage_cases(request):
    cases = CaseReports.objects.filter(officer=request.user,confirmed=False)

    return render(request, 'app/manage_cases.html', {
        'cases': cases
    })

@login_required
def assigned_cases(request):
    user = request.user

    assigned = Reports.objects.filter(assignedpolice=user.policeid)

    taken = Reports.objects.filter(
        assignedpolice=user.policeid,
        status='Taken'
    )

    return render(request, 'app/assigned_cases.html', {
        'assigned_cases': assigned.exclude(status='Taken'),
        'taken_cases': taken
    })

@login_required
def regional_reports(request):
    user = request.user

    reports = Reports.objects.filter(
        regionname=user.state,
        assignedpolice=None
    )

    eligible_officers = Users.objects.filter(
        state=user.state,
        city=user.city,
        station=user.station,
        rank__in=['Constable', 'Sub-Inspector', 'Inspector']
    )

    return render(request, 'app/regional_reports.html', {
        'reports': reports,
        'officers': eligible_officers
    })

@login_required
@require_POST
def assign_case(request):
    report_id = request.POST.get('report_id')
    officer_username = request.POST.get('officer')

    try:
        report = Reports.objects.get(id=report_id)
        officer = Users.objects.get(username=officer_username)

        report.assignedpolice = officer.id
        report.save()

        messages.success(request, 'Case successfully assigned.')

    except Reports.DoesNotExist:
        messages.error(request, 'Report not found.')

    except Users.DoesNotExist:
        messages.error(request, 'Officer not found.')

    return redirect('regional_reports')

@login_required
@session_role_required(['Admin', 'Superintendent', 'Director General'])
def status_change_requests(request):

    user = request.user

    region_requests = RegionChangeRequests.objects.filter(
        status='Pending'
    )

    rank_requests = RankChangeRequests.objects.filter(
        status='Pending'
    )

    Region_requests = []
    Rank_requests = []

    for req in region_requests:
        if req.user.state == user.state and req.user.city ==user.city and req.user.station == user.station:
            Region_requests.append(req)

    for req in rank_requests:
        if req.user.state == user.state and req.user.city == user.city and req.user.station == user.station:
            Rank_requests.append(req)
    
    context = {
        'region_requests': Region_requests,
        'rank_requests': Rank_requests,
    }

    return render(request, 'app/status_change_requests.html', context)

@login_required
@session_role_required(['Admin', 'Superintendent', 'Director General'])
def process_change_request(request, request_type, request_id, action):

    if request.method == 'POST':

        if request_type == 'region':

            req = get_object_or_404(
                RegionChangeRequests,
                id=request_id
            )

            if action == 'accept':
                req.status = 'accepted'
                req.save()

            elif action == 'reject':
                req.delete()

        elif request_type == 'rank':

            req = get_object_or_404(
                RankChangeRequests,
                id=request_id
            )

            if action == 'accept':
                req.status = 'accepted'
                req.save()

            elif action == 'reject':
                req.delete()

    return redirect('status_change_requests')


@login_required
def regional_reports1(request):
    reports = Reports.objects.filter(
        regionname=request.user.state
    )

    return render(request, 'app/regional_reports1.html', {
        'reports': reports
    })

@login_required
def user_dashboard(request):
    return render(request, 'app/user_dashboard.html', {
        'username': request.user.username,
        'rank': request.user.rank,
    })

@login_required
def user_dashboard1(request):
    return render(request, 'app/user_dashboard1.html', {
        'username': request.user.username,
        'rank': request.user.rank,
    })

@login_required
@session_role_required(['Admin', 'Superintendent', 'Director General'])
def admin_requests(request):

    if request.method == 'POST':

        request_type = request.POST.get('request_type')
        request_id = request.POST.get('request_id')
        action = request.POST.get('action')

        if request_type == 'rank':

            req = get_object_or_404(
                RankChangeRequests,
                id=request_id
            )

            if action == 'apply':
                user = req.user
                user.rank = req.requested_rank
                user.save()
                req.delete()

            elif action == 'reject':
                req.delete()

        elif request_type == 'region':

            req = get_object_or_404(
                RegionChangeRequests,
                id=request_id
            )

            if action == 'apply':

                user = req.user
                user.state = req.new_state
                user.city = req.new_city
                user.station = req.new_station
                user.save()

                req.delete()

            elif action == 'reject':
                req.delete()

        return redirect('admin_requests')

    rank_requests = RankChangeRequests.objects.filter(
        status='accepted'
    )

    region_requests = RegionChangeRequests.objects.filter(
        status='accepted'
    )

    return render(
        request,
        'app/admin_requests.html',
        {
            'rank_requests': rank_requests,
            'region_requests': region_requests
        }
    )

@login_required
@session_role_required(['Admin', 'Superintendent', 'Director General'])
def delete_user(request):

    if request.method == 'POST':

        user_id = request.POST.get('user_id')

        user = get_object_or_404(
            Users,
            id=user_id
        )

        user.delete()

    return redirect('admin_users')

@login_required
@session_role_required(['Admin', 'Superintendent', 'Director General'])
def edit_user(request):

    if request.method == 'POST':

        user_id = request.POST.get('user_id')

        user = get_object_or_404(
            Users,
            id=user_id
        )

        user.username = request.POST.get('username')
        user.policeid = request.POST.get('policeid')
        user.rank = request.POST.get('rank')
        user.email = request.POST.get('email')
        user.state = request.POST.get('state')
        user.city = request.POST.get('city')
        user.station = request.POST.get('station')

        user.save()

    return redirect('admin_users')

@login_required
@require_http_methods(["GET", "POST"])
@session_role_required(['Admin', 'Superintendent', 'Director General'])
def admin_users(request):

    if request.method == "POST":

        username = request.POST.get("username", "").strip()
        password = request.POST.get("password", "").strip()
        email = request.POST.get("email", "").strip()
        police_id = request.POST.get("policeid", "").strip()
        rank = request.POST.get("rank")
        state = request.POST.get("state")
        city = request.POST.get("city")
        station = request.POST.get("station")

        if not username or not password:

            messages.error(
                request,
                "Username and password are required."
            )

        elif Users.objects.filter(username=username).exists():

            messages.error(
                request,
                "Username already exists."
            )

        elif Users.objects.filter(email=email).exists():

            messages.error(
                request,
                "Email already exists."
            )

        else:

            try:

                user = Users.objects.create_user(
                    username=username,
                    password=password,
                    email=email
                )

                user.policeid = police_id or None
                user.rank = rank
                user.state = state
                user.city = city
                user.station = station

                user.save()

                messages.success(
                    request,
                    "User added successfully!"
                )

                return redirect("admin_users")

            except IntegrityError:

                messages.error(
                    request,
                    "Database error — user not created."
                )

    users_qs = Users.objects.all().order_by("id")

    return render(
        request,
        "app/admin_users.html",
        {"users": users_qs},
    )

@login_required
@session_role_required(['Admin', 'Superintendent', 'Director General'])
def admin_reports(request):

    reports = Reports.objects.all().order_by('-reportdate')

    return render(
        request,
        'app/admin_reports.html',
        {
            'reports': reports
        }
    )


class CustomLoginView(LoginView):
    authentication_form = AuthenticationForm
    template_name = 'app/login.html'

    def form_valid(self, form):
        user = form.get_user()
        login(self.request, user)

        rank = getattr(user, 'rank', None)

        if rank in ['Constable', 'Sub-Inspector', 'Inspector']:
            return redirect('user_dashboard1')

        elif rank in ['Superintendent', 'Director General']:
            return redirect('user_dashboard')

        elif rank == 'Admin':
            return redirect('admin_reports')

        return redirect('home')

def report_crime(request):

    if request.method == 'POST':

        files = request.FILES.getlist('evidence_files')

        accepted = []
        rejected = []

        if files:
            try:
                validate_total_size(files, max_mb=50)

            except ValidationError as e:
                messages.error(request, str(e))
                return redirect('report_crime')

            for f in files:

                try:
                    mime = validate_file(f)
                    accepted.append((f, mime))

                except ValidationError as e:
                    rejected.append(str(e))

        saved_file_paths = []

        try:
            with transaction.atomic():

                report = Reports.objects.create(
                    regionname=request.POST.get('region'),
                    crimetype=request.POST.get('crime_type'),
                    description=request.POST.get('description'),
                    status='Pending'
                )

                for f, mime in accepted:
                        if mime.startswith('image/'):
                            inst = EvidentImages(report=report, image=f)
                            inst.save()
                            # the FileField saved the file; record its storage path
                            if inst.image and inst.image.name:
                                saved_file_paths.append(inst.image.name)
                        elif mime.startswith('video/'):
                            inst = EvidentVideos(report=report, video=f)
                            inst.save()
                            if inst.video and inst.video.name:
                                saved_file_paths.append(inst.video.name)
        except Exception as exc:
            for path in saved_file_paths:
                try:
                    default_storage.delete(path)
                except Exception:
                    pass

            print("ERROR:", repr(exc))

            messages.error(
                request,
                f"Report creation failed: {str(exc)}"
            )

            return redirect('report_crime')

        for msg in rejected:
            messages.warning(request, msg)

        messages.success(
            request,
            f"{len(accepted)} file(s) uploaded successfully."
        )

        return redirect('home')

    return render(request, 'app/report_crime.html')


def home(request):
    """Renders the home page."""
    assert isinstance(request, HttpRequest)
    return render(
        request,
        'app/index.html',
        {
            'title':'Home Page',
            'year':datetime.now().year,
        }
    )

def contact(request):
    """Renders the contact page."""
    assert isinstance(request, HttpRequest)
    return render(
        request,
        'app/contact.html',
        {
            'title':'Contact',
            'message':'Your contact page.',
            'year':datetime.now().year,
        }
    )

def about(request):
    """Renders the about page."""
    assert isinstance(request, HttpRequest)
    return render(
        request,
        'app/about.html',
        {
            'title':'About',
            'message':'Your application description page.',
            'year':datetime.now().year,
        }
    )
