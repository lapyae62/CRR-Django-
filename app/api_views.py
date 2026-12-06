import csv
import json
import mimetypes
import os
from functools import wraps

import pyotp
from django.conf import settings
from django.contrib.auth import authenticate, login, logout, update_session_auth_hash
from django.contrib.auth.password_validation import validate_password
from django.contrib.auth.tokens import default_token_generator
from django.contrib.sessions.models import Session
from django.core.cache import cache
from django.core.exceptions import ValidationError
from django.core.files.storage import default_storage
from django.core.mail import send_mail
from django.core.paginator import Paginator
from django.db import IntegrityError, connection, transaction
from django.db.models import Count, Q
from django.http import FileResponse, Http404, HttpResponse, JsonResponse
from django.middleware.csrf import get_token
from django.shortcuts import get_object_or_404
from django.utils import timezone
from django.utils.encoding import force_bytes, force_str
from django.utils.http import urlsafe_base64_decode, urlsafe_base64_encode
from django.views.decorators.csrf import ensure_csrf_cookie
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from app.constants import (
    ADMIN_RANKS,
    CITY_OPTIONS,
    CRIME_TYPES,
    DEFAULT_STATIONS,
    HIGHER_RANKS,
    LOWER_RANKS,
    RANKS,
    REGIONS,
)
from app.models import (
    AuditLog,
    CaseNote,
    CaseReports,
    DutyStatus,
    EvidentImages,
    EvidentVideos,
    Feedback,
    Notification,
    RankChangeRequests,
    RegionChangeRequests,
    ReportStatus,
    Reports,
    UserSession,
    Users,
)
from app.utils.upload_validators import make_safe_filename, validate_file, validate_total_size


def api_login_required(view_func):
    @wraps(view_func)
    def _wrapped(request, *args, **kwargs):
        if not request.user.is_authenticated:
            return JsonResponse({'error': 'Authentication required.'}, status=401)
        return view_func(request, *args, **kwargs)
    return _wrapped


def api_role_required(allowed_roles):
    def decorator(view_func):
        @wraps(view_func)
        @api_login_required
        def _wrapped(request, *args, **kwargs):
            user_role = getattr(request.user, 'rank', None)
            if user_role not in allowed_roles and not request.user.is_superuser:
                return JsonResponse({'error': 'Unauthorized access.'}, status=403)
            return view_func(request, *args, **kwargs)
        return _wrapped
    return decorator


def _client_ip(request):
    xff = request.META.get('HTTP_X_FORWARDED_FOR')
    if xff:
        return xff.split(',')[0].strip()
    return request.META.get('REMOTE_ADDR', 'unknown')


def _check_rate_limit(request, scope, limit=10, window_seconds=300):
    key = f"rl:{scope}:{_client_ip(request)}"
    count = cache.get(key, 0)
    if count >= limit:
        return False
    if count == 0:
        cache.set(key, 1, timeout=window_seconds)
    else:
        try:
            cache.incr(key)
        except ValueError:
            cache.set(key, 1, timeout=window_seconds)
    return True


def _log_action(actor, action, target_type='', target_id=None, details=''):
    AuditLog.objects.create(
        actor=actor if (actor and actor.is_authenticated) else None,
        action=action,
        target_type=target_type,
        target_id=target_id,
        details=details,
    )


def _notify(recipient, title, message, link=''):
    if recipient:
        Notification.objects.create(
            recipient=recipient,
            title=title,
            message=message,
            link=link,
        )


def _paginate_queryset(queryset, request, default_size=20):
    try:
        page_num = max(1, int(request.GET.get('page', 1)))
    except ValueError:
        page_num = 1
    try:
        page_size = min(100, max(1, int(request.GET.get('page_size', default_size))))
    except ValueError:
        page_size = default_size

    paginator = Paginator(queryset, page_size)
    page_obj = paginator.get_page(page_num)
    return page_obj, {
        'page': page_obj.number,
        'page_size': page_size,
        'total_pages': paginator.num_pages,
        'total_items': paginator.count,
    }


def _parse_json_body(request):
    if not request.body:
        return {}
    try:
        return json.loads(request.body.decode('utf-8'))
    except (ValueError, UnicodeDecodeError):
        return None


def _get_payload(request):
    if request.content_type and 'application/json' in request.content_type:
        return _parse_json_body(request)
    return request.POST


def _validate_location(state, city, station):
    if state and state not in REGIONS:
        return f'Invalid state: {state}'
    if city and state and city not in CITY_OPTIONS.get(state, []):
        return f'Invalid city "{city}" for state "{state}".'
    if station and station not in DEFAULT_STATIONS:
        return f'Invalid station: {station}'
    return None


def _media_api_url(field_file):
    if not field_file or not field_file.name:
        return None
    return f"/api/media/{field_file.name.lstrip('/')}"


def _serialize_user(user):
    return {
        'id': user.id,
        'username': user.username,
        'first_name': user.first_name,
        'last_name': user.last_name,
        'email': user.email,
        'policeid': user.policeid,
        'rank': user.rank,
        'state': user.state,
        'city': user.city,
        'station': user.station,
        'duty_status': user.duty_status,
        'totp_enabled': user.totp_enabled,
        'is_active': user.is_active,
        'is_superuser': user.is_superuser,
    }


def _serialize_report(report):
    return {
        'id': report.id,
        'tracking_code': report.tracking_code,
        'regionname': report.regionname,
        'crimetype': report.crimetype,
        'description': report.description,
        'status': report.status,
        'reportdate': report.reportdate.isoformat() if report.reportdate else None,
        'casedate': report.casedate.isoformat() if report.casedate else None,
        'assignedpolice_id': report.assignedpolice_id,
        'assignedpolice_username': report.assignedpolice.username if report.assignedpolice else None,
        'assigned_by_username': report.assigned_by.username if report.assigned_by else None,
        'images': [_media_api_url(img.image) for img in report.images.all() if img.image],
        'videos': [_media_api_url(vid.video) for vid in report.videos.all() if vid.video],
    }


def _serialize_case(case):
    return {
        'id': case.id,
        'report_id': case.report_id,
        'tracking_code': case.report.tracking_code if case.report else None,
        'crimetype': case.report.crimetype if case.report else None,
        'regionname': case.report.regionname if case.report else None,
        'state': case.state,
        'city': case.city,
        'station': case.station,
        'suspects': case.suspects,
        'culprit': case.culprit,
        'casedescription': case.casedescription,
        'officer': case.officer.username if case.officer else None,
        'chiefofficer': case.chiefofficer.username if case.chiefofficer else None,
        'reportdate': case.reportdate.isoformat() if case.reportdate else None,
        'confirmed': case.confirmed,
        'escalated': case.escalated,
        'escalation_reason': case.escalation_reason,
        'images': [_media_api_url(img.image) for img in case.report.images.all() if img.image] if case.report else [],
        'videos': [_media_api_url(vid.video) for vid in case.report.videos.all() if vid.video] if case.report else [],
        'notes': [
            {
                'id': n.id,
                'author': n.author.username if n.author else 'System',
                'note': n.note,
                'created_at': n.created_at.isoformat(),
            }
            for n in case.notes.all()
        ],
    }


def _save_evidence_files(files, report):
    """Validate and save uploaded image/video evidence files with UUID filenames."""
    accepted = []
    rejected = []

    if files:
        validate_total_size(files, max_mb=50)
        for f in files:
            try:
                mime = validate_file(f)
                f.name = make_safe_filename(f.name)
                accepted.append((f, mime))
            except ValidationError as exc:
                rejected.append(str(exc))

    saved_file_paths = []
    try:
        for f, mime in accepted:
            if mime.startswith('image/'):
                inst = EvidentImages(report=report, image=f)
                inst.save()
                if inst.image and inst.image.name:
                    saved_file_paths.append(inst.image.name)
            elif mime.startswith('video/'):
                inst = EvidentVideos(report=report, video=f)
                inst.save()
                if inst.video and inst.video.name:
                    saved_file_paths.append(inst.video.name)
    except Exception:
        for path in saved_file_paths:
            try:
                default_storage.delete(path)
            except Exception:
                pass
        raise

    return len(accepted), rejected, saved_file_paths


@require_GET
def api_metadata(request):
    return JsonResponse({
        'regions': REGIONS,
        'city_options': CITY_OPTIONS,
        'stations': DEFAULT_STATIONS,
        'ranks': RANKS,
        'lower_ranks': LOWER_RANKS,
        'higher_ranks': HIGHER_RANKS,
        'crime_types': CRIME_TYPES,
    })


@require_GET
@api_login_required
def api_media(request, file_path):
    media_root = os.path.realpath(settings.MEDIA_ROOT)
    candidate = os.path.realpath(os.path.join(media_root, file_path))
    if not (candidate == media_root or candidate.startswith(media_root + os.sep)):
        raise Http404('Invalid file path.')
    if not os.path.isfile(candidate):
        raise Http404('File not found.')

    user = request.user
    if not (user.is_superuser or user.rank == 'Admin'):
        ev_img = EvidentImages.objects.filter(image=file_path).select_related('report').first()
        ev_vid = EvidentVideos.objects.filter(video=file_path).select_related('report').first() if not ev_img else None
        ev = ev_img or ev_vid
        if not ev:
            return JsonResponse({'error': 'Unauthorized access to evidence.'}, status=403)
        report = ev.report
        if report.assignedpolice_id != user.id and report.regionname != user.state:
            return JsonResponse({'error': 'Unauthorized access to evidence.'}, status=403)

    content_type, _ = mimetypes.guess_type(candidate)
    return FileResponse(open(candidate, 'rb'), content_type=content_type or 'application/octet-stream')


@require_GET
@ensure_csrf_cookie
def api_csrf(request):
    return JsonResponse({'csrfToken': get_token(request)})


@require_POST
def api_login(request):
    if not _check_rate_limit(request, 'login', limit=10, window_seconds=300):
        return JsonResponse({'error': 'Too many login attempts. Please try again later.'}, status=429)

    data = _get_payload(request)
    if data is None:
        return JsonResponse({'error': 'Invalid JSON payload.'}, status=400)

    username = (data.get('username') or '').strip()
    password = data.get('password') or ''

    if not username or not password:
        return JsonResponse({'error': 'Username and password are required.'}, status=400)

    user = authenticate(request, username=username, password=password)
    if user is None:
        _log_action(None, 'login_failed', 'Users', details=f'Failed login for username={username}')
        return JsonResponse({'error': 'Invalid username or password.'}, status=401)

    if user.totp_enabled:
        request.session['pending_2fa_user_id'] = user.id
        return JsonResponse({'requires_2fa': True})

    login(request, user)
    _record_user_session(request, user)
    _log_action(user, 'login_success', 'Users', target_id=user.id, details=_request_context_detail(request))
    return JsonResponse({'user': _serialize_user(user)})


@require_POST
def api_verify_2fa(request):
    if not _check_rate_limit(request, 'verify_2fa', limit=10, window_seconds=300):
        return JsonResponse({'error': 'Too many 2FA attempts. Please try again later.'}, status=429)

    data = _get_payload(request)
    if data is None:
        return JsonResponse({'error': 'Invalid JSON payload.'}, status=400)

    pending_id = request.session.get('pending_2fa_user_id')
    if not pending_id:
        return JsonResponse({'error': 'No pending 2FA session. Please sign in again.'}, status=400)

    otp_code = (data.get('otp_code') or '').strip()
    user = get_object_or_404(Users, id=pending_id)
    totp = pyotp.TOTP(user.totp_secret)
    if not totp.verify(otp_code, valid_window=1):
        _log_action(user, 'login_2fa_failed', 'Users', target_id=user.id, details=_request_context_detail(request))
        return JsonResponse({'error': 'Invalid 2FA verification code.'}, status=401)

    request.session.pop('pending_2fa_user_id', None)
    login(request, user)
    _record_user_session(request, user)
    _log_action(user, 'login_2fa_success', 'Users', target_id=user.id, details=_request_context_detail(request))
    return JsonResponse({'user': _serialize_user(user)})


@require_POST
def api_logout(request):
    if request.user.is_authenticated:
        session_key = request.session.session_key
        if session_key:
            UserSession.objects.filter(user=request.user, session_key=session_key).delete()
        _log_action(request.user, 'logout', 'Users', target_id=request.user.id, details=_request_context_detail(request))
    logout(request)
    return JsonResponse({'detail': 'Logged out successfully.'})


@require_GET
@ensure_csrf_cookie
def api_me(request):
    if not request.user.is_authenticated:
        return JsonResponse({'authenticated': False, 'user': None})
    _record_user_session(request, request.user)
    return JsonResponse({'authenticated': True, 'user': _serialize_user(request.user)})


@require_POST
def api_report_crime(request):
    if not _check_rate_limit(request, 'report_crime', limit=10, window_seconds=600):
        return JsonResponse({'error': 'Rate limit exceeded. Please wait before submitting another report.'}, status=429)

    region = (request.POST.get('region') or '').strip()
    crime_type = (request.POST.get('crime_type') or '').strip()
    description = (request.POST.get('description') or '').strip()

    if not region or not crime_type or not description:
        return JsonResponse(
            {'error': 'Region, crime type, and description are required.'},
            status=400,
        )
    if region not in REGIONS:
        return JsonResponse({'error': f'Invalid region: {region}'}, status=400)
    if crime_type not in CRIME_TYPES:
        return JsonResponse({'error': f'Invalid crime type: {crime_type}'}, status=400)

    files = request.FILES.getlist('evidence_files')
    saved_paths = []
    try:
        with transaction.atomic():
            report = Reports.objects.create(
                regionname=region,
                crimetype=crime_type,
                description=description,
                status=ReportStatus.PENDING,
            )
            uploaded_count, rejected, saved_paths = _save_evidence_files(files, report)
            _log_action(
                request.user if request.user.is_authenticated else None,
                'report_created',
                'Reports',
                target_id=report.id,
                details=f'{crime_type} in {region}',
            )
    except ValidationError as exc:
        return JsonResponse({'error': str(exc)}, status=400)
    except Exception as exc:
        for path in saved_paths:
            try:
                default_storage.delete(path)
            except Exception:
                pass
        return JsonResponse({'error': f'Report creation failed: {str(exc)}'}, status=500)

    return JsonResponse(
        {
            'report': _serialize_report(report),
            'uploaded_count': uploaded_count,
            'warnings': rejected,
            'message': 'Crime report submitted successfully.',
        },
        status=201,
    )


@require_POST
def api_feedback(request):
    if not _check_rate_limit(request, 'feedback', limit=10, window_seconds=600):
        return JsonResponse({'error': 'Rate limit exceeded. Please wait before sending more feedback.'}, status=429)

    data = _get_payload(request)
    if data is None:
        return JsonResponse({'error': 'Invalid JSON payload.'}, status=400)

    name = (data.get('name') or '').strip()
    email = (data.get('email') or '').strip()
    message = (data.get('message') or '').strip()

    if not name or not email or not message:
        return JsonResponse({'error': 'Name, email, and message are required.'}, status=400)

    fb = Feedback.objects.create(name=name, email=email, message=message)
    return JsonResponse(
        {'id': fb.id, 'message': 'Feedback submitted successfully.'},
        status=201,
    )


@require_POST
@api_login_required
def api_profile_update(request):
    data = _get_payload(request)
    if data is None:
        return JsonResponse({'error': 'Invalid JSON payload.'}, status=400)

    user = request.user
    first_name = (data.get('first_name') if data.get('first_name') is not None else user.first_name).strip()
    last_name = (data.get('last_name') if data.get('last_name') is not None else user.last_name).strip()
    email = (data.get('email') if data.get('email') is not None else user.email).strip()

    if email and email != user.email and Users.objects.filter(email=email).exclude(id=user.id).exists():
        return JsonResponse({'error': 'Email is already in use by another account.'}, status=400)

    changed = []
    if first_name != user.first_name:
        changed.append('first_name')
    if last_name != user.last_name:
        changed.append('last_name')
    if email != user.email:
        changed.append('email')

    user.first_name = first_name
    user.last_name = last_name
    user.email = email
    user.save()
    _log_action(
        user,
        'profile_updated',
        'Users',
        target_id=user.id,
        details=f"updated: {', '.join(changed)}" if changed else 'no fields changed',
    )
    return JsonResponse({'user': _serialize_user(user), 'message': 'Profile updated successfully.'})


@require_POST
@api_login_required
def api_profile_password(request):
    data = _get_payload(request)
    if data is None:
        return JsonResponse({'error': 'Invalid JSON payload.'}, status=400)

    current_password = data.get('current_password') or ''
    new_password = data.get('new_password') or ''

    if not current_password or not new_password:
        return JsonResponse({'error': 'Current password and new password are required.'}, status=400)

    user = request.user
    if not user.check_password(current_password):
        return JsonResponse({'error': 'Current password is incorrect.'}, status=400)

    try:
        validate_password(new_password, user=user)
    except ValidationError as exc:
        return JsonResponse({'error': ' '.join(exc.messages)}, status=400)

    user.set_password(new_password)
    user.save()
    update_session_auth_hash(request, user)
    _log_action(user, 'password_changed', 'Users', target_id=user.id, details=f'IP {_client_ip(request)}')
    return JsonResponse({'message': 'Password updated successfully.'})


@require_GET
@api_login_required
def api_profile_requests(request):
    region_reqs = RegionChangeRequests.objects.filter(user=request.user).order_by('-created_at')
    rank_reqs = RankChangeRequests.objects.filter(user=request.user).order_by('-created_at')

    return JsonResponse({
        'region_requests': [
            {
                'id': r.id,
                'current_state': r.current_state,
                'current_city': r.current_city,
                'current_station': r.current_station,
                'new_state': r.new_state,
                'new_city': r.new_city,
                'new_station': r.new_station,
                'status': r.status,
                'created_at': r.created_at.isoformat(),
            }
            for r in region_reqs
        ],
        'rank_requests': [
            {
                'id': r.id,
                'current_rank': r.current_rank,
                'requested_rank': r.requested_rank,
                'status': r.status,
                'created_at': r.created_at.isoformat(),
            }
            for r in rank_reqs
        ],
    })


@require_POST
@api_login_required
def api_request_region_change(request):
    data = _get_payload(request)
    if data is None:
        return JsonResponse({'error': 'Invalid JSON payload.'}, status=400)

    state = (data.get('state') or '').strip()
    city = (data.get('city') or '').strip()
    station = (data.get('station') or '').strip()

    if not state or not city or not station:
        return JsonResponse({'error': 'State, city, and station are required.'}, status=400)

    loc_err = _validate_location(state, city, station)
    if loc_err:
        return JsonResponse({'error': loc_err}, status=400)

    user = request.user
    req = RegionChangeRequests.objects.create(
        user=user,
        current_state=user.state or '',
        current_city=user.city or '',
        current_station=user.station or '',
        new_state=state,
        new_city=city,
        new_station=station,
        status='Pending',
    )
    _log_action(user, 'region_change_requested', 'RegionChangeRequests', target_id=req.id, details=f'{state}/{city}/{station}')
    return JsonResponse({'id': req.id, 'message': 'Region change request submitted.'}, status=201)


@require_POST
@api_login_required
def api_request_rank_change(request):
    data = _get_payload(request)
    if data is None:
        return JsonResponse({'error': 'Invalid JSON payload.'}, status=400)

    new_rank = (data.get('new_rank') or data.get('requested_rank') or '').strip()
    if not new_rank:
        return JsonResponse({'error': 'Requested rank is required.'}, status=400)
    if new_rank not in RANKS or new_rank == 'Admin':
        return JsonResponse({'error': f'Invalid requested rank: {new_rank}'}, status=400)

    user = request.user
    req = RankChangeRequests.objects.create(
        user=user,
        current_rank=user.rank or '',
        requested_rank=new_rank,
        status='Pending',
    )
    _log_action(user, 'rank_change_requested', 'RankChangeRequests', target_id=req.id, details=new_rank)
    return JsonResponse({'id': req.id, 'message': 'Rank change request submitted.'}, status=201)


def _filter_reports(queryset, request):
    q = (request.GET.get('q') or '').strip()
    status = (request.GET.get('status') or '').strip()
    region = (request.GET.get('region') or '').strip()
    crime_type = (request.GET.get('crime_type') or '').strip()

    if q:
        queryset = queryset.filter(
            Q(description__icontains=q) | Q(crimetype__icontains=q) | Q(regionname__icontains=q)
        )
    if status:
        queryset = queryset.filter(status=status)
    if region:
        queryset = queryset.filter(regionname=region)
    if crime_type:
        queryset = queryset.filter(crimetype=crime_type)
    return queryset


@require_GET
@api_role_required(LOWER_RANKS)
def api_officer_regional_reports(request):
    qs = Reports.objects.filter(regionname=request.user.state).prefetch_related('images', 'videos').order_by('-reportdate')
    qs = _filter_reports(qs, request)
    page_obj, pagination = _paginate_queryset(qs, request)
    return JsonResponse({
        'reports': [_serialize_report(r) for r in page_obj],
        'pagination': pagination,
    })


@require_GET
@api_role_required(LOWER_RANKS)
def api_officer_assigned_cases(request):
    assigned_qs = Reports.objects.filter(assignedpolice=request.user).prefetch_related('images', 'videos').order_by('-reportdate')
    q = (request.GET.get('q') or '').strip()
    if q:
        assigned_qs = assigned_qs.filter(
            Q(description__icontains=q) | Q(crimetype__icontains=q) | Q(regionname__icontains=q) | Q(tracking_code__icontains=q)
        )
    pending_take = assigned_qs.exclude(status=ReportStatus.TAKEN).exclude(status=ReportStatus.RESOLVED)
    taken = assigned_qs.filter(status__in=[ReportStatus.TAKEN, ReportStatus.RESOLVED])
    return JsonResponse({
        'assigned_cases': [_serialize_report(r) for r in pending_take],
        'taken_cases': [_serialize_report(r) for r in taken],
    })


@require_POST
@api_role_required(LOWER_RANKS)
def api_officer_take_case(request):
    data = _get_payload(request)
    if data is None:
        return JsonResponse({'error': 'Invalid JSON payload.'}, status=400)

    report_id = data.get('report_id')
    if not report_id:
        return JsonResponse({'error': 'report_id is required.'}, status=400)

    report = get_object_or_404(Reports, id=report_id)
    if report.assignedpolice_id != request.user.id:
        return JsonResponse({'error': 'This report is not assigned to you.'}, status=403)

    if CaseReports.objects.filter(report=report).exists():
        return JsonResponse({'error': 'Case has already been taken.'}, status=400)

    user = request.user
    with transaction.atomic():
        case = CaseReports.objects.create(
            report=report,
            state=user.state or '',
            city=user.city or '',
            station=user.station or '',
            officer=user,
            chiefofficer=report.assigned_by,
            casedescription=report.description,
            confirmed=False,
        )
        report.status = ReportStatus.TAKEN
        if not report.casedate:
            report.casedate = timezone.localdate()
        report.save()
        _log_action(user, 'case_taken', 'CaseReports', target_id=case.id, details=f'Report #{report.id}')

    return JsonResponse({'case': _serialize_case(case), 'message': 'Case taken successfully.'}, status=201)


@require_GET
@api_role_required(LOWER_RANKS)
def api_officer_cases(request):
    cases = (
        CaseReports.objects.filter(officer=request.user)
        .select_related('report', 'chiefofficer')
        .prefetch_related('report__images', 'report__videos', 'notes__author')
        .order_by('-reportdate')
    )
    q = (request.GET.get('q') or '').strip()
    if q:
        cases = cases.filter(
            Q(casedescription__icontains=q) | Q(suspects__icontains=q) | Q(culprit__icontains=q) | Q(report__tracking_code__icontains=q)
        )
    confirmed_param = (request.GET.get('confirmed') or '').strip().lower()
    if confirmed_param in ('true', 'false'):
        cases = cases.filter(confirmed=(confirmed_param == 'true'))
    return JsonResponse({'cases': [_serialize_case(c) for c in cases]})


@require_http_methods(['GET', 'POST'])
@api_role_required(LOWER_RANKS)
def api_officer_case_detail(request, case_id):
    case = get_object_or_404(CaseReports, id=case_id, officer=request.user)

    if request.method == 'GET':
        return JsonResponse({'case': _serialize_case(case)})

    data = _get_payload(request)
    if data is None:
        return JsonResponse({'error': 'Invalid JSON payload.'}, status=400)

    files = request.FILES.getlist('evidence_files')
    saved_paths = []
    try:
        with transaction.atomic():
            case.suspects = data.get('suspects', case.suspects) or ''
            case.culprit = data.get('culprit', case.culprit) or ''
            case.casedescription = data.get('casedescription', case.casedescription) or ''
            confirm_val = data.get('confirmed', data.get('confirm', case.confirmed))
            if isinstance(confirm_val, bool):
                case.confirmed = confirm_val
            else:
                case.confirmed = str(confirm_val).lower() in ('true', 'on', '1', 'yes')
            case.save()

            if case.confirmed and case.report.status != ReportStatus.RESOLVED:
                case.report.status = ReportStatus.RESOLVED
                case.report.save()

            uploaded_count, rejected, saved_paths = _save_evidence_files(files, case.report)
            _log_action(
                request.user,
                'case_updated',
                'CaseReports',
                target_id=case.id,
                details=f'confirmed={case.confirmed}, files={uploaded_count}',
            )
    except ValidationError as exc:
        return JsonResponse({'error': str(exc)}, status=400)
    except Exception as exc:
        for path in saved_paths:
            try:
                default_storage.delete(path)
            except Exception:
                pass
        return JsonResponse({'error': f'Case update failed: {str(exc)}'}, status=500)

    return JsonResponse({
        'case': _serialize_case(case),
        'uploaded_count': uploaded_count,
        'warnings': rejected,
        'message': 'Case updated successfully.',
    })


@require_GET
@api_role_required(ADMIN_RANKS)
def api_supervisor_regional_reports(request):
    user = request.user
    qs = Reports.objects.filter(
        regionname=user.state,
        assignedpolice=None,
    ).prefetch_related('images', 'videos').order_by('-reportdate')
    qs = _filter_reports(qs, request)
    page_obj, pagination = _paginate_queryset(qs, request)

    eligible_officers = Users.objects.filter(
        state=user.state,
        city=user.city,
        station=user.station,
        rank__in=LOWER_RANKS,
    ).order_by('username')

    active_counts = dict(
        CaseReports.objects.filter(officer__in=eligible_officers, confirmed=False)
        .values_list('officer_id')
        .annotate(cnt=Count('id'))
    )
    officers_data = []
    for o in eligible_officers:
        item = _serialize_user(o)
        item['active_cases_count'] = active_counts.get(o.id, 0)
        officers_data.append(item)

    return JsonResponse({
        'reports': [_serialize_report(r) for r in page_obj],
        'officers': officers_data,
        'pagination': pagination,
    })


@require_POST
@api_role_required(ADMIN_RANKS)
def api_supervisor_assign_case(request):
    data = _get_payload(request)
    if data is None:
        return JsonResponse({'error': 'Invalid JSON payload.'}, status=400)

    report_id = data.get('report_id')
    officer_id = data.get('officer_id') or data.get('officer')

    if not report_id or not officer_id:
        return JsonResponse({'error': 'report_id and officer_id are required.'}, status=400)

    report = get_object_or_404(Reports, id=report_id)
    if str(officer_id).isdigit():
        officer = get_object_or_404(Users, id=int(officer_id))
    else:
        officer = get_object_or_404(Users, username=officer_id)

    if officer.duty_status == DutyStatus.OFF_DUTY:
        return JsonResponse(
            {'error': f'Cannot assign case: officer {officer.username} is currently Off Duty.'},
            status=400,
        )

    report.assignedpolice = officer
    report.assigned_by = request.user
    report.casedate = timezone.localdate()
    report.status = ReportStatus.ASSIGNED
    report.save()

    _log_action(
        request.user,
        'case_assigned',
        'Reports',
        target_id=report.id,
        details=f'Assigned to {officer.username}',
    )
    _notify(
        officer,
        'New Case Assigned',
        f'Report #{report.id} ({report.crimetype} in {report.regionname}) was assigned to you.',
        '/officer/assigned-cases',
    )

    return JsonResponse({
        'report': _serialize_report(report),
        'message': f'Case assigned to {officer.username}.',
    })


@require_POST
@api_role_required(ADMIN_RANKS)
def api_supervisor_reassign_case(request):
    data = _get_payload(request)
    if data is None:
        return JsonResponse({'error': 'Invalid JSON payload.'}, status=400)

    case_id = data.get('case_id')
    officer_id = data.get('officer_id')
    if not case_id or not officer_id:
        return JsonResponse({'error': 'case_id and officer_id are required.'}, status=400)

    case = get_object_or_404(CaseReports.objects.select_related('report', 'officer'), id=case_id)
    officer = get_object_or_404(Users, id=int(officer_id))
    if officer.duty_status == DutyStatus.OFF_DUTY:
        return JsonResponse(
            {'error': f'Cannot reassign case: officer {officer.username} is currently Off Duty.'},
            status=400,
        )

    prev_username = case.officer.username if case.officer else 'Unassigned'
    with transaction.atomic():
        case.officer = officer
        case.chiefofficer = request.user
        case.escalated = False
        case.escalation_reason = ''
        case.save(update_fields=['officer', 'chiefofficer', 'escalated', 'escalation_reason'])

        case.report.assignedpolice = officer
        case.report.assigned_by = request.user
        case.report.status = ReportStatus.TAKEN
        case.report.save(update_fields=['assignedpolice', 'assigned_by', 'status'])

        CaseNote.objects.create(
            case=case,
            author=request.user,
            note=f'Supervisor reassigned case from {prev_username} to {officer.username}.',
        )

    _log_action(request.user, 'case_reassigned', 'CaseReports', target_id=case.id, details=f'{prev_username} -> {officer.username}')
    _notify(
        officer,
        'New Case Assigned',
        f'Case #{case.id} ({case.crimetype} in {case.state}) was reassigned to you.',
        '/officer/manage-cases',
    )
    return JsonResponse({'case': _serialize_case(case), 'message': f'Case reassigned to {officer.username}.'})


def _supervisor_request_scope_filter(qs, user):
    qs = qs.exclude(user=user)
    if user.rank == 'Admin':
        return qs
    if user.rank == 'Director General':
        return qs.filter(
            Q(user__state=user.state, user__city=user.city, user__station=user.station, user__rank__in=LOWER_RANKS)
            | Q(user__state=user.state, user__rank='Superintendent')
        )
    return qs.filter(
        user__state=user.state,
        user__city=user.city,
        user__station=user.station,
        user__rank__in=LOWER_RANKS,
    )


@require_GET
@api_role_required(ADMIN_RANKS)
def api_supervisor_change_requests(request):
    user = request.user
    status_filter = (request.GET.get('status') or 'pending').strip().lower()

    region_qs = RegionChangeRequests.objects.select_related('user').order_by('-created_at')
    rank_qs = RankChangeRequests.objects.select_related('user').order_by('-created_at')

    if status_filter == 'processed':
        region_qs = region_qs.filter(status__in=['accepted', 'Approved', 'Rejected'])
        rank_qs = rank_qs.filter(status__in=['accepted', 'Approved', 'Rejected'])
    elif status_filter != 'all':
        region_qs = region_qs.filter(status='Pending')
        rank_qs = rank_qs.filter(status='Pending')

    region_qs = _supervisor_request_scope_filter(region_qs, user)
    rank_qs = _supervisor_request_scope_filter(rank_qs, user)

    return JsonResponse({
        'region_requests': [
            {
                'id': r.id,
                'username': r.user.username,
                'policeid': r.user.policeid,
                'rank': r.user.rank,
                'current_state': r.current_state,
                'current_city': r.current_city,
                'current_station': r.current_station,
                'new_state': r.new_state,
                'new_city': r.new_city,
                'new_station': r.new_station,
                'status': r.status,
                'created_at': r.created_at.isoformat(),
            }
            for r in region_qs
        ],
        'rank_requests': [
            {
                'id': r.id,
                'username': r.user.username,
                'policeid': r.user.policeid,
                'current_rank': r.current_rank,
                'requested_rank': r.requested_rank,
                'status': r.status,
                'created_at': r.created_at.isoformat(),
            }
            for r in rank_qs
        ],
    })


@require_POST
@api_role_required(ADMIN_RANKS)
def api_supervisor_process_request(request, request_type, request_id, action):
    if action not in ('accept', 'reject'):
        return JsonResponse({'error': 'Invalid action.'}, status=400)

    if request_type == 'region':
        qs = _supervisor_request_scope_filter(RegionChangeRequests.objects.select_related('user'), request.user)
        req = qs.filter(id=request_id).first()
    elif request_type == 'rank':
        qs = _supervisor_request_scope_filter(RankChangeRequests.objects.select_related('user'), request.user)
        req = qs.filter(id=request_id).first()
    else:
        return JsonResponse({'error': 'Invalid request type.'}, status=400)

    if not req:
        return JsonResponse({'error': 'Request not found or outside your supervisory scope.'}, status=404)

    req.status = 'accepted' if action == 'accept' else 'Rejected'
    req.save()

    _log_action(
        request.user,
        f'{request_type}_change_{action}ed',
        req.__class__.__name__,
        target_id=req.id,
    )
    _notify(
        req.user,
        f'{request_type.title()} Change {action.title()}ed',
        f'Your {request_type} change request was {action}ed by supervisor {request.user.username}.',
        '/profile',
    )

    return JsonResponse({'message': f'Request {action}ed.'})


@require_GET
@api_role_required(ADMIN_RANKS)
def api_admin_reports(request):
    qs = Reports.objects.all().select_related('assignedpolice', 'assigned_by').prefetch_related('images', 'videos').order_by('-reportdate')
    qs = _filter_reports(qs, request)
    page_obj, pagination = _paginate_queryset(qs, request)
    return JsonResponse({
        'reports': [_serialize_report(r) for r in page_obj],
        'pagination': pagination,
    })


@require_http_methods(['GET', 'POST'])
@api_role_required(ADMIN_RANKS)
def api_admin_users(request):
    if request.method == 'GET':
        qs = Users.objects.all().order_by('id')
        q = (request.GET.get('q') or '').strip()
        rank = (request.GET.get('rank') or '').strip()
        state = (request.GET.get('state') or '').strip()
        if q:
            qs = qs.filter(Q(username__icontains=q) | Q(email__icontains=q) | Q(state__icontains=q))
        if rank:
            qs = qs.filter(rank=rank)
        if state:
            qs = qs.filter(state=state)
        page_obj, pagination = _paginate_queryset(qs, request)
        return JsonResponse({
            'users': [_serialize_user(u) for u in page_obj],
            'pagination': pagination,
        })

    data = _get_payload(request)
    if data is None:
        return JsonResponse({'error': 'Invalid JSON payload.'}, status=400)

    username = (data.get('username') or '').strip()
    password = (data.get('password') or '').strip()
    email = (data.get('email') or '').strip()
    police_id = data.get('policeid')
    rank = (data.get('rank') or '').strip()
    state = (data.get('state') or '').strip()
    city = (data.get('city') or '').strip()
    station = (data.get('station') or '').strip()

    if not username or not password:
        return JsonResponse({'error': 'Username and password are required.'}, status=400)
    if rank and rank not in RANKS:
        return JsonResponse({'error': f'Invalid rank: {rank}'}, status=400)

    loc_err = _validate_location(state, city, station)
    if loc_err:
        return JsonResponse({'error': loc_err}, status=400)

    if Users.objects.filter(username=username).exists():
        return JsonResponse({'error': 'Username already exists.'}, status=400)
    if email and Users.objects.filter(email=email).exists():
        return JsonResponse({'error': 'Email already exists.'}, status=400)

    try:
        validate_password(password)
    except ValidationError as exc:
        return JsonResponse({'error': ' '.join(exc.messages)}, status=400)

    try:
        user = Users.objects.create_user(
            username=username,
            password=password,
            email=email,
        )
        user.policeid = int(police_id) if police_id not in (None, '') else None
        user.rank = rank
        user.state = state
        user.city = city
        user.station = station
        user.save()
        _log_action(request.user, 'user_created', 'Users', target_id=user.id, details=user.username)
    except (ValueError, IntegrityError) as exc:
        return JsonResponse({'error': f'Failed to create user: {str(exc)}'}, status=400)

    return JsonResponse({'user': _serialize_user(user), 'message': 'User created successfully.'}, status=201)


@require_http_methods(['PUT', 'PATCH', 'DELETE'])
@api_role_required(ADMIN_RANKS)
def api_admin_user_detail(request, user_id):
    user = get_object_or_404(Users, id=user_id)

    if request.method == 'DELETE':
        if user.id == request.user.id:
            return JsonResponse({'error': 'You cannot delete your own account.'}, status=400)
        username = user.username
        user.delete()
        _log_action(request.user, 'user_deleted', 'Users', target_id=user_id, details=username)
        return JsonResponse({'message': 'User deleted successfully.'})

    data = _get_payload(request)
    if data is None:
        return JsonResponse({'error': 'Invalid JSON payload.'}, status=400)

    username = (data.get('username') or user.username).strip()
    if username != user.username and Users.objects.filter(username=username).exists():
        return JsonResponse({'error': 'Username already exists.'}, status=400)

    email = (data.get('email') if data.get('email') is not None else user.email).strip()
    if email and email != user.email and Users.objects.filter(email=email).exists():
        return JsonResponse({'error': 'Email already exists.'}, status=400)

    rank = data.get('rank', user.rank)
    if rank and rank not in RANKS:
        return JsonResponse({'error': f'Invalid rank: {rank}'}, status=400)

    state = data.get('state', user.state) or ''
    city = data.get('city', user.city) or ''
    station = data.get('station', user.station) or ''
    loc_err = _validate_location(state, city, station)
    if loc_err:
        return JsonResponse({'error': loc_err}, status=400)

    if data.get('password'):
        try:
            validate_password(data['password'], user=user)
        except ValidationError as exc:
            return JsonResponse({'error': ' '.join(exc.messages)}, status=400)

    police_id = data.get('policeid', user.policeid)
    try:
        user.username = username
        user.email = email
        user.policeid = int(police_id) if police_id not in (None, '') else None
        user.rank = rank
        user.state = state
        user.city = city
        user.station = station
        if 'is_active' in data and user.id != request.user.id:
            user.is_active = bool(data.get('is_active'))
        if data.get('password'):
            user.set_password(data['password'])
        user.save()
        _log_action(request.user, 'user_updated', 'Users', target_id=user.id, details=user.username)
    except (ValueError, IntegrityError) as exc:
        return JsonResponse({'error': f'Failed to update user: {str(exc)}'}, status=400)

    return JsonResponse({'user': _serialize_user(user), 'message': 'User updated successfully.'})


@require_http_methods(['GET', 'POST'])
@api_role_required(ADMIN_RANKS)
def api_admin_requests(request):
    if request.method == 'GET':
        rank_requests = RankChangeRequests.objects.filter(
            Q(status='accepted') | Q(status='Pending', user__rank__in=HIGHER_RANKS)
        ).exclude(user=request.user).select_related('user')
        region_requests = RegionChangeRequests.objects.filter(
            Q(status='accepted') | Q(status='Pending', user__rank__in=HIGHER_RANKS)
        ).exclude(user=request.user).select_related('user')

        return JsonResponse({
            'rank_requests': [
                {
                    'id': r.id,
                    'username': r.user.username,
                    'policeid': r.user.policeid,
                    'current_rank': r.current_rank,
                    'requested_rank': r.requested_rank,
                    'state': r.user.state,
                    'city': r.user.city,
                    'station': r.user.station,
                    'created_at': r.created_at.isoformat(),
                }
                for r in rank_requests
            ],
            'region_requests': [
                {
                    'id': r.id,
                    'username': r.user.username,
                    'policeid': r.user.policeid,
                    'current_state': r.current_state,
                    'current_city': r.current_city,
                    'current_station': r.current_station,
                    'new_state': r.new_state,
                    'new_city': r.new_city,
                    'new_station': r.new_station,
                    'created_at': r.created_at.isoformat(),
                }
                for r in region_requests
            ],
        })

    data = _get_payload(request)
    if data is None:
        return JsonResponse({'error': 'Invalid JSON payload.'}, status=400)

    request_type = data.get('request_type')
    request_id = data.get('request_id')
    action = data.get('action')

    if request_type not in ('rank', 'region') or action not in ('apply', 'reject'):
        return JsonResponse({'error': 'Invalid request_type or action.'}, status=400)

    if request_type == 'rank':
        req = get_object_or_404(RankChangeRequests, id=request_id)
        if action == 'apply':
            with transaction.atomic():
                req.user.rank = req.requested_rank
                req.user.save()
                req.status = 'Approved'
                req.save()
                _log_action(
                    request.user,
                    'rank_change_applied',
                    'RankChangeRequests',
                    target_id=req.id,
                    details=f'{req.user.username}: {req.current_rank} -> {req.requested_rank}',
                )
                _notify(req.user, 'Rank Change Approved', f'Your rank has been updated to {req.requested_rank}.', '/profile')
            return JsonResponse({'message': f'Rank updated for {req.user.username}.'})
        req.status = 'Rejected'
        req.save()
        _log_action(
            request.user,
            'rank_change_rejected_admin',
            'RankChangeRequests',
            target_id=req.id,
            details=f'{req.user.username}: {req.current_rank} -> {req.requested_rank}',
        )
        _notify(req.user, 'Rank Change Rejected', 'Your rank change request was rejected by Admin.', '/profile')
        return JsonResponse({'message': 'Rank change request rejected.'})

    req = get_object_or_404(RegionChangeRequests, id=request_id)
    if action == 'apply':
        with transaction.atomic():
            req.user.state = req.new_state
            req.user.city = req.new_city
            req.user.station = req.new_station
            req.user.save()
            req.status = 'Approved'
            req.save()
            _log_action(
                request.user,
                'region_change_applied',
                'RegionChangeRequests',
                target_id=req.id,
                details=f'{req.user.username}: {req.current_state}/{req.current_station} -> {req.new_state}/{req.new_station}',
            )
            _notify(req.user, 'Region Transfer Approved', f'Your station has been updated to {req.new_state}, {req.new_city}, {req.new_station}.', '/profile')
        return JsonResponse({'message': f'Region updated for {req.user.username}.'})
    req.status = 'Rejected'
    req.save()
    _log_action(
        request.user,
        'region_change_rejected_admin',
        'RegionChangeRequests',
        target_id=req.id,
        details=f'{req.user.username}: {req.current_state}/{req.current_station} -> {req.new_state}/{req.new_station}',
    )
    _notify(req.user, 'Region Transfer Rejected', 'Your region change request was rejected by Admin.', '/profile')
    return JsonResponse({'message': 'Region change request rejected.'})


@require_GET
@api_role_required(ADMIN_RANKS)
def api_admin_feedback(request):
    qs = Feedback.objects.all().order_by('-created_at')
    page_obj, pagination = _paginate_queryset(qs, request)
    return JsonResponse({
        'feedback': [
            {
                'id': f.id,
                'name': f.name,
                'email': f.email,
                'message': f.message,
                'resolved': f.resolved,
                'created_at': f.created_at.isoformat(),
            }
            for f in page_obj
        ],
        'pagination': pagination,
    })


@require_POST
@api_role_required(ADMIN_RANKS)
def api_admin_feedback_resolve(request, feedback_id):
    fb = get_object_or_404(Feedback, id=feedback_id)
    fb.resolved = not fb.resolved
    fb.save()
    _log_action(request.user, 'feedback_toggled', 'Feedback', target_id=fb.id, details=f'resolved={fb.resolved}')
    return JsonResponse({'id': fb.id, 'resolved': fb.resolved, 'message': 'Feedback status updated.'})


@require_GET
@api_role_required(ADMIN_RANKS)
def api_admin_audit_logs(request):
    qs = AuditLog.objects.select_related('actor').all()
    q = (request.GET.get('q') or '').strip()
    category = (request.GET.get('category') or '').strip().lower()
    if q:
        qs = qs.filter(Q(action__icontains=q) | Q(details__icontains=q) | Q(actor__username__icontains=q))
    if category == 'auth':
        qs = qs.filter(Q(action__icontains='login') | Q(action__icontains='logout') | Q(action__icontains='2fa') | Q(action__icontains='password') | Q(action__icontains='session'))
    elif category == 'cases':
        qs = qs.filter(Q(action__icontains='case') | Q(action__icontains='report'))
    elif category == 'requests':
        qs = qs.filter(Q(action__icontains='change'))
    elif category == 'users':
        qs = qs.filter(Q(action__icontains='user_') | Q(action__icontains='duty_'))
    page_obj, pagination = _paginate_queryset(qs, request, default_size=30)
    return JsonResponse({
        'logs': [
            {
                'id': log.id,
                'actor': log.actor.username if log.actor else 'anonymous',
                'action': log.action,
                'target_type': log.target_type,
                'target_id': log.target_id,
                'details': log.details,
                'created_at': log.created_at.isoformat(),
            }
            for log in page_obj
        ],
        'pagination': pagination,
    })


@require_GET
def api_track_report(request, tracking_code):
    code = (tracking_code or '').strip()
    report = Reports.objects.filter(tracking_code__iexact=code).first()
    if not report:
        return JsonResponse({'error': 'No report found with that tracking code.'}, status=404)
    return JsonResponse({
        'report': {
            'tracking_code': report.tracking_code,
            'regionname': report.regionname,
            'crimetype': report.crimetype,
            'status': report.status,
            'reportdate': report.reportdate.isoformat() if report.reportdate else None,
            'casedate': report.casedate.isoformat() if report.casedate else None,
        }
    })


@require_POST
def api_password_reset_request(request):
    if not _check_rate_limit(request, 'password_reset', limit=5, window_seconds=300):
        return JsonResponse({'error': 'Too many password reset requests. Please try again later.'}, status=429)

    data = _get_payload(request)
    if data is None:
        return JsonResponse({'error': 'Invalid JSON payload.'}, status=400)

    email = (data.get('email') or '').strip()
    if not email:
        return JsonResponse({'error': 'Email address is required.'}, status=400)

    user = Users.objects.filter(email__iexact=email).first()
    if user:
        uid = urlsafe_base64_encode(force_bytes(user.pk))
        token = default_token_generator.make_token(user)
        reset_link = f"{settings.FRONTEND_URL}/reset-password/{uid}/{token}"
        send_mail(
            subject='CRR System Password Reset',
            message=f'Hello {user.username},\n\nReset your password using the link below:\n{reset_link}\n',
            from_email=settings.DEFAULT_FROM_EMAIL,
            recipient_list=[user.email],
            fail_silently=True,
        )
        _log_action(user, 'password_reset_requested', 'Users', target_id=user.id)

    return JsonResponse({
        'message': 'If an account matches that email, password reset instructions have been sent.'
    })


@require_POST
def api_password_reset_confirm(request):
    data = _get_payload(request)
    if data is None:
        return JsonResponse({'error': 'Invalid JSON payload.'}, status=400)

    uid = (data.get('uid') or '').strip()
    token = (data.get('token') or '').strip()
    new_password = data.get('new_password') or ''

    if not uid or not token or not new_password:
        return JsonResponse({'error': 'UID, token, and new password are required.'}, status=400)

    try:
        user_id = force_str(urlsafe_base64_decode(uid))
        user = Users.objects.get(pk=user_id)
    except (ValueError, TypeError, OverflowError, Users.DoesNotExist):
        return JsonResponse({'error': 'Invalid password reset link.'}, status=400)

    if not default_token_generator.check_token(user, token):
        return JsonResponse({'error': 'Password reset link is invalid or expired.'}, status=400)

    try:
        validate_password(new_password, user=user)
    except ValidationError as exc:
        return JsonResponse({'error': ' '.join(exc.messages)}, status=400)

    user.set_password(new_password)
    user.save()
    _log_action(user, 'password_reset_completed', 'Users', target_id=user.id)
    return JsonResponse({'message': 'Password has been reset successfully. You can now sign in.'})


@require_GET
@api_login_required
def api_dashboard_summary(request):
    user = request.user
    role = getattr(user, 'rank', None)

    if role in LOWER_RANKS:
        regional_qs = Reports.objects.filter(regionname=user.state)
        cases_qs = (
            CaseReports.objects.filter(officer=user)
            .select_related('report', 'chiefofficer')
            .prefetch_related('report__images', 'report__videos', 'notes__author')
            .order_by('-reportdate')
        )
        active_qs = cases_qs.filter(confirmed=False)
        kpis = [
            {'label': 'Regional Reports', 'value': regional_qs.count()},
            {'label': 'Active Cases', 'value': active_qs.count()},
            {'label': 'Resolved Cases', 'value': cases_qs.filter(confirmed=True).count()},
            {'label': 'Escalated Cases', 'value': cases_qs.filter(escalated=True).count()},
        ]
        by_status = list(regional_qs.values('status').annotate(count=Count('id')).order_by('-count'))
        by_crime_type = list(regional_qs.values('crimetype').annotate(count=Count('id')).order_by('-count'))
        return JsonResponse({
            'kpis': kpis,
            'by_status': by_status,
            'by_crime_type': by_crime_type,
            'duty_status': user.duty_status,
            'active_cases': [_serialize_case(c) for c in active_qs[:5]],
        })
    elif role in HIGHER_RANKS:
        regional_qs = Reports.objects.filter(regionname=user.state)
        station_officers = Users.objects.filter(
            state=user.state,
            city=user.city,
            station=user.station,
            rank__in=LOWER_RANKS,
        ).order_by('username')
        on_duty_count = station_officers.filter(
            duty_status__in=[DutyStatus.ON_DUTY, DutyStatus.ON_PATROL],
        ).count()
        active_counts = dict(
            CaseReports.objects.filter(officer__in=station_officers, confirmed=False)
            .values_list('officer_id')
            .annotate(cnt=Count('id'))
        )
        station_roster = [
            {
                'id': o.id,
                'username': o.username,
                'rank': o.rank,
                'duty_status': o.duty_status,
                'active_cases_count': active_counts.get(o.id, 0),
            }
            for o in station_officers
        ]
        escalated_qs = (
            CaseReports.objects.filter(state=user.state, escalated=True, confirmed=False)
            .select_related('report', 'officer', 'chiefofficer')
            .prefetch_related('report__images', 'report__videos', 'notes__author')
            .order_by('-reportdate')
        )
        pending_region = _supervisor_request_scope_filter(RegionChangeRequests.objects.filter(status='Pending'), user).count()
        pending_rank = _supervisor_request_scope_filter(RankChangeRequests.objects.filter(status='Pending'), user).count()
        kpis = [
            {'label': 'Unassigned in Region', 'value': regional_qs.filter(assignedpolice=None).count()},
            {'label': 'On-Duty Station Officers', 'value': on_duty_count},
            {'label': 'Pending Station Requests', 'value': pending_region + pending_rank},
            {'label': 'Resolved in Region', 'value': regional_qs.filter(status=ReportStatus.RESOLVED).count()},
        ]
        by_status = list(regional_qs.values('status').annotate(count=Count('id')).order_by('-count'))
        by_crime_type = list(regional_qs.values('crimetype').annotate(count=Count('id')).order_by('-count'))
        return JsonResponse({
            'kpis': kpis,
            'by_status': by_status,
            'by_crime_type': by_crime_type,
            'duty_status': user.duty_status,
            'station_roster': station_roster,
            'escalated_cases': [_serialize_case(c) for c in escalated_qs[:5]],
        })
    else:
        all_reports = Reports.objects.all()
        kpis = [
            {'label': 'Total Reports', 'value': all_reports.count()},
            {'label': 'Pending Assignment', 'value': all_reports.filter(status=ReportStatus.PENDING).count()},
            {'label': 'Total Personnel', 'value': Users.objects.count()},
            {'label': 'Open Feedback', 'value': Feedback.objects.filter(resolved=False).count()},
        ]
        by_status = list(all_reports.values('status').annotate(count=Count('id')).order_by('-count'))
        by_crime_type = list(all_reports.values('crimetype').annotate(count=Count('id')).order_by('-count'))
        by_region = list(all_reports.values('regionname').annotate(count=Count('id')).order_by('-count')[:8])
        personnel_by_rank = list(Users.objects.values('rank').annotate(count=Count('id')).order_by('-count'))
        personnel_by_duty = list(Users.objects.values('duty_status').annotate(count=Count('id')).order_by('-count'))
        recent_logs = [
            {
                'id': log.id,
                'actor': log.actor.username if log.actor else 'anonymous',
                'action': log.action,
                'target_type': log.target_type,
                'details': log.details,
                'created_at': log.created_at.isoformat(),
            }
            for log in AuditLog.objects.select_related('actor').all()[:5]
        ]
        return JsonResponse({
            'kpis': kpis,
            'by_status': by_status,
            'by_crime_type': by_crime_type,
            'by_region': by_region,
            'personnel_by_rank': personnel_by_rank,
            'personnel_by_duty': personnel_by_duty,
            'recent_audit_logs': recent_logs,
        })


@require_POST
@api_role_required(LOWER_RANKS + ADMIN_RANKS)
def api_officer_case_note(request, case_id):
    case = get_object_or_404(CaseReports, id=case_id)
    if request.user.rank in LOWER_RANKS and case.officer_id != request.user.id:
        return JsonResponse({'error': 'Unauthorized.'}, status=403)

    data = _get_payload(request)
    if data is None:
        return JsonResponse({'error': 'Invalid JSON payload.'}, status=400)

    note_text = (data.get('note') or '').strip()
    if not note_text:
        return JsonResponse({'error': 'Note text is required.'}, status=400)

    note = CaseNote.objects.create(case=case, author=request.user, note=note_text)
    _log_action(request.user, 'case_note_added', 'CaseReports', target_id=case.id, details=f'Note ({len(note_text)} chars)')
    return JsonResponse({
        'note': {
            'id': note.id,
            'author': request.user.username,
            'note': note.note,
            'created_at': note.created_at.isoformat(),
        },
        'message': 'Note added.',
    }, status=201)


def _csv_safe(value):
    text = '' if value is None else str(value)
    if text and text[0] in ('=', '+', '-', '@'):
        return "'" + text
    return text


@require_GET
@api_role_required(ADMIN_RANKS)
def api_admin_reports_export(request):
    qs = Reports.objects.all().select_related('assignedpolice').order_by('-reportdate')
    qs = _filter_reports(qs, request)

    response = HttpResponse(content_type='text/csv')
    response['Content-Disposition'] = 'attachment; filename="crime_reports.csv"'
    writer = csv.writer(response)
    writer.writerow(['ID', 'Tracking Code', 'Region', 'Crime Type', 'Status', 'Assigned Officer', 'Report Date', 'Description'])
    for r in qs:
        writer.writerow([
            r.id,
            _csv_safe(r.tracking_code),
            _csv_safe(r.regionname),
            _csv_safe(r.crimetype),
            _csv_safe(r.status),
            _csv_safe(r.assignedpolice.username if r.assignedpolice else 'Unassigned'),
            r.reportdate.isoformat() if r.reportdate else '',
            _csv_safe(r.description),
        ])
    return response


@require_GET
@api_role_required(ADMIN_RANKS)
def api_admin_audit_logs_export(request):
    qs = AuditLog.objects.select_related('actor').all()

    response = HttpResponse(content_type='text/csv')
    response['Content-Disposition'] = 'attachment; filename="audit_logs.csv"'
    writer = csv.writer(response)
    writer.writerow(['ID', 'Timestamp', 'Actor', 'Action', 'Target Type', 'Target ID', 'Details'])
    for log in qs:
        writer.writerow([
            log.id,
            log.created_at.isoformat(),
            _csv_safe(log.actor.username if log.actor else 'anonymous'),
            _csv_safe(log.action),
            _csv_safe(log.target_type),
            log.target_id or '',
            _csv_safe(log.details),
        ])
    return response


@require_GET
def api_health(request):
    try:
        with connection.cursor() as cursor:
            cursor.execute('SELECT 1')
        cache_status = 'locmem'
        if getattr(settings, 'REDIS_URL', None):
            cache.set('_health_ping', '1', 5)
            cache_status = 'connected' if cache.get('_health_ping') == '1' else 'degraded'
        return JsonResponse({'status': 'ok', 'database': 'connected', 'cache': cache_status})
    except Exception as exc:
        return JsonResponse({'status': 'error', 'database': str(exc)}, status=503)


@require_GET
@api_login_required
def api_2fa_setup(request):
    user = request.user
    if not user.totp_secret:
        user.totp_secret = pyotp.random_base32()
        user.save(update_fields=['totp_secret'])
    totp = pyotp.TOTP(user.totp_secret)
    uri = totp.provisioning_uri(name=user.email or user.username, issuer_name='CRR System')
    return JsonResponse({
        'totp_enabled': user.totp_enabled,
        'secret': user.totp_secret,
        'otpauth_uri': uri,
    })


@require_POST
@api_login_required
def api_2fa_enable(request):
    data = _get_payload(request)
    if data is None:
        return JsonResponse({'error': 'Invalid JSON payload.'}, status=400)

    otp_code = (data.get('otp_code') or '').strip()
    user = request.user
    if not user.totp_secret:
        return JsonResponse({'error': '2FA setup has not been initialized.'}, status=400)

    if not pyotp.TOTP(user.totp_secret).verify(otp_code, valid_window=1):
        return JsonResponse({'error': 'Invalid verification code.'}, status=400)

    user.totp_enabled = True
    user.save(update_fields=['totp_enabled'])
    _log_action(user, '2fa_enabled', 'Users', target_id=user.id, details=f'IP {_client_ip(request)}')
    _notify(user, '2FA Enabled', 'Two-factor authentication has been enabled on your account.', '/profile')
    return JsonResponse({'totp_enabled': True, 'message': 'Two-factor authentication enabled.'})


@require_POST
@api_login_required
def api_2fa_disable(request):
    data = _get_payload(request)
    if data is None:
        return JsonResponse({'error': 'Invalid JSON payload.'}, status=400)

    password = data.get('password') or ''
    user = request.user
    if not user.check_password(password):
        return JsonResponse({'error': 'Incorrect password.'}, status=400)

    user.totp_enabled = False
    user.totp_secret = ''
    user.save(update_fields=['totp_enabled', 'totp_secret'])
    _log_action(user, '2fa_disabled', 'Users', target_id=user.id, details=f'IP {_client_ip(request)}')
    return JsonResponse({'totp_enabled': False, 'message': 'Two-factor authentication disabled.'})


@require_GET
@api_login_required
def api_notifications(request):
    qs = Notification.objects.filter(recipient=request.user)[:30]
    unread_count = Notification.objects.filter(recipient=request.user, is_read=False).count()
    return JsonResponse({
        'unread_count': unread_count,
        'notifications': [
            {
                'id': n.id,
                'title': n.title,
                'message': n.message,
                'link': n.link,
                'is_read': n.is_read,
                'created_at': n.created_at.isoformat(),
            }
            for n in qs
        ],
    })


@require_POST
@api_login_required
def api_notifications_mark_read(request):
    data = _get_payload(request)
    if data is None:
        return JsonResponse({'error': 'Invalid JSON payload.'}, status=400)

    if data.get('all'):
        Notification.objects.filter(recipient=request.user, is_read=False).update(is_read=True)
    elif data.get('notification_id'):
        Notification.objects.filter(recipient=request.user, id=data['notification_id']).update(is_read=True)
    return JsonResponse({'message': 'Notifications updated.'})


@require_POST
@api_login_required
def api_duty_status(request):
    data = _get_payload(request)
    if data is None:
        return JsonResponse({'error': 'Invalid JSON payload.'}, status=400)

    status_val = (data.get('duty_status') or '').strip()
    valid_statuses = [choice[0] for choice in DutyStatus.choices]
    if status_val not in valid_statuses:
        return JsonResponse({'error': f'Invalid duty_status. Must be one of: {", ".join(valid_statuses)}'}, status=400)

    user = request.user
    user.duty_status = status_val
    user.save(update_fields=['duty_status'])
    _log_action(user, 'duty_status_updated', 'Users', target_id=user.id, details=status_val)
    return JsonResponse({'user': _serialize_user(user), 'message': f'Duty status updated to {status_val}.'})


@require_POST
@api_role_required(LOWER_RANKS)
def api_officer_case_escalate(request, case_id):
    case = get_object_or_404(CaseReports, id=case_id, officer=request.user)
    data = _get_payload(request)
    if data is None:
        return JsonResponse({'error': 'Invalid JSON payload.'}, status=400)

    reason = (data.get('reason') or '').strip()
    if not reason:
        return JsonResponse({'error': 'Escalation reason is required.'}, status=400)

    case.escalated = True
    case.escalation_reason = reason
    case.save(update_fields=['escalated', 'escalation_reason'])

    _log_action(request.user, 'case_escalated', 'CaseReports', target_id=case.id, details=reason)
    if case.chiefofficer:
        _notify(
            case.chiefofficer,
            f'Case #{case.id} Escalated',
            f'{request.user.username} requested backup/review: {reason}',
            '/supervisor/regional-reports',
        )
    else:
        for sup in Users.objects.filter(rank__in=HIGHER_RANKS, state=case.state):
            _notify(
                sup,
                f'Case #{case.id} Escalated',
                f'{request.user.username} requested backup/review: {reason}',
                '/supervisor/regional-reports',
            )

    return JsonResponse({'case': _serialize_case(case), 'message': 'Case escalated to supervisor.'})


def _request_context_detail(request):
    device = _parse_device_name(request.META.get('HTTP_USER_AGENT') or '')
    return f'{device} · IP {_client_ip(request)}'


def _parse_device_name(user_agent):
    ua = (user_agent or '').lower()
    if not ua:
        return 'Web Browser'
    if 'edg/' in ua or 'edge/' in ua:
        browser = 'Microsoft Edge'
    elif 'opr/' in ua or 'opera' in ua:
        browser = 'Opera'
    elif 'firefox/' in ua:
        browser = 'Firefox'
    elif 'chrome/' in ua and 'chromium' not in ua:
        browser = 'Chrome'
    elif 'safari/' in ua:
        browser = 'Safari'
    elif 'python' in ua or 'curl' in ua:
        browser = 'API / Test Client'
    else:
        browser = 'Web Browser'

    if 'iphone' in ua or 'ipad' in ua:
        os_name = 'iOS'
    elif 'android' in ua:
        os_name = 'Android'
    elif 'windows' in ua:
        os_name = 'Windows'
    elif 'mac os' in ua or 'macintosh' in ua:
        os_name = 'macOS'
    elif 'linux' in ua:
        os_name = 'Linux'
    else:
        os_name = 'Unknown OS'
    return f'{browser} on {os_name}'


def _record_user_session(request, user):
    if not request.session.session_key:
        request.session.save()
    session_key = request.session.session_key
    if not session_key:
        return
    ua = (request.META.get('HTTP_USER_AGENT') or '')[:300]
    ip = _client_ip(request)[:64]
    device_name = _parse_device_name(ua)
    obj, created = UserSession.objects.get_or_create(
        user=user,
        session_key=session_key,
        defaults={
            'device_name': device_name,
            'user_agent': ua,
            'ip_address': ip,
        },
    )
    if not created:
        obj.device_name = device_name
        obj.user_agent = ua
        obj.ip_address = ip
        obj.save(update_fields=['device_name', 'user_agent', 'ip_address', 'last_active'])


@require_GET
def api_profile_sessions(request):
    if not request.user.is_authenticated:
        return JsonResponse({'error': 'Authentication required.'}, status=401)
    _record_user_session(request, request.user)
    current_key = request.session.session_key

    sessions_qs = UserSession.objects.filter(user=request.user)
    keys = list(sessions_qs.values_list('session_key', flat=True))
    valid_keys = set(
        Session.objects.filter(session_key__in=keys, expire_date__gt=timezone.now()).values_list('session_key', flat=True)
    )
    if current_key:
        valid_keys.add(current_key)
    UserSession.objects.filter(user=request.user).exclude(session_key__in=valid_keys).delete()

    data = [
        {
            'id': s.id,
            'device_name': s.device_name,
            'ip_address': s.ip_address or '127.0.0.1',
            'created_at': s.created_at.isoformat(),
            'last_active': s.last_active.isoformat(),
            'is_current': s.session_key == current_key,
        }
        for s in UserSession.objects.filter(user=request.user).order_by('-last_active')
    ]
    return JsonResponse({'sessions': data})


@require_POST
def api_profile_session_terminate(request, session_id):
    if not request.user.is_authenticated:
        return JsonResponse({'error': 'Authentication required.'}, status=401)
    target = get_object_or_404(UserSession, id=session_id, user=request.user)
    if target.session_key == request.session.session_key:
        return JsonResponse({'error': 'Cannot terminate your current active session. Use Sign Out instead.'}, status=400)
    Session.objects.filter(session_key=target.session_key).delete()
    detail = f'{target.device_name} · IP {target.ip_address or "127.0.0.1"}'
    target.delete()
    _log_action(request.user, 'session_terminated', 'UserSession', target_id=session_id, details=detail)
    return JsonResponse({'message': 'Device session terminated.'})


@require_POST
def api_profile_sessions_terminate_others(request):
    if not request.user.is_authenticated:
        return JsonResponse({'error': 'Authentication required.'}, status=401)
    current_key = request.session.session_key
    others = UserSession.objects.filter(user=request.user).exclude(session_key=current_key)
    other_keys = list(others.values_list('session_key', flat=True))
    count = others.count()
    if other_keys:
        Session.objects.filter(session_key__in=other_keys).delete()
        others.delete()
    _log_action(request.user, 'sessions_terminated_others', 'UserSession', details=f'count={count}')
    return JsonResponse({'message': f'Terminated {count} other session(s).'})
