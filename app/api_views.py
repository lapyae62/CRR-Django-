import json
import mimetypes
import os
from functools import wraps

from django.conf import settings
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.password_validation import validate_password
from django.core.cache import cache
from django.core.exceptions import ValidationError
from django.core.files.storage import default_storage
from django.core.paginator import Paginator
from django.db import IntegrityError, transaction
from django.db.models import Q
from django.http import FileResponse, Http404, JsonResponse
from django.middleware.csrf import get_token
from django.shortcuts import get_object_or_404
from django.utils import timezone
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
    CaseReports,
    EvidentImages,
    EvidentVideos,
    Feedback,
    RankChangeRequests,
    RegionChangeRequests,
    ReportStatus,
    Reports,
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
        'email': user.email,
        'policeid': user.policeid,
        'rank': user.rank,
        'state': user.state,
        'city': user.city,
        'station': user.station,
        'is_superuser': user.is_superuser,
    }


def _serialize_report(report):
    return {
        'id': report.id,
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
        'images': [_media_api_url(img.image) for img in case.report.images.all() if img.image] if case.report else [],
        'videos': [_media_api_url(vid.video) for vid in case.report.videos.all() if vid.video] if case.report else [],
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

    login(request, user)
    _log_action(user, 'login_success', 'Users', target_id=user.id)
    return JsonResponse({'user': _serialize_user(user)})


@require_POST
def api_logout(request):
    if request.user.is_authenticated:
        _log_action(request.user, 'logout', 'Users', target_id=request.user.id)
    logout(request)
    return JsonResponse({'detail': 'Logged out successfully.'})


@require_GET
@ensure_csrf_cookie
def api_me(request):
    if not request.user.is_authenticated:
        return JsonResponse({'authenticated': False, 'user': None})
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
        .prefetch_related('report__images', 'report__videos')
        .order_by('-reportdate')
    )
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

    return JsonResponse({
        'reports': [_serialize_report(r) for r in page_obj],
        'officers': [_serialize_user(o) for o in eligible_officers],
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

    return JsonResponse({
        'report': _serialize_report(report),
        'message': f'Case assigned to {officer.username}.',
    })


@require_GET
@api_role_required(ADMIN_RANKS)
def api_supervisor_change_requests(request):
    user = request.user
    region_qs = RegionChangeRequests.objects.filter(status='Pending').select_related('user')
    rank_qs = RankChangeRequests.objects.filter(status='Pending').select_related('user')

    if user.rank != 'Admin':
        region_qs = region_qs.filter(
            user__state=user.state,
            user__city=user.city,
            user__station=user.station,
        )
        rank_qs = rank_qs.filter(
            user__state=user.state,
            user__city=user.city,
            user__station=user.station,
        )

    return JsonResponse({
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
        req = get_object_or_404(RegionChangeRequests, id=request_id)
    elif request_type == 'rank':
        req = get_object_or_404(RankChangeRequests, id=request_id)
    else:
        return JsonResponse({'error': 'Invalid request type.'}, status=400)

    req.status = 'accepted' if action == 'accept' else 'Rejected'
    req.save()

    _log_action(
        request.user,
        f'{request_type}_change_{action}ed',
        req.__class__.__name__,
        target_id=req.id,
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
        if q:
            qs = qs.filter(Q(username__icontains=q) | Q(email__icontains=q) | Q(state__icontains=q))
        if rank:
            qs = qs.filter(rank=rank)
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
        rank_requests = RankChangeRequests.objects.filter(status='accepted').select_related('user')
        region_requests = RegionChangeRequests.objects.filter(status='accepted').select_related('user')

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
                _log_action(request.user, 'rank_change_applied', 'RankChangeRequests', target_id=req.id, details=req.user.username)
            return JsonResponse({'message': f'Rank updated for {req.user.username}.'})
        req.status = 'Rejected'
        req.save()
        _log_action(request.user, 'rank_change_rejected_admin', 'RankChangeRequests', target_id=req.id)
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
            _log_action(request.user, 'region_change_applied', 'RegionChangeRequests', target_id=req.id, details=req.user.username)
        return JsonResponse({'message': f'Region updated for {req.user.username}.'})
    req.status = 'Rejected'
    req.save()
    _log_action(request.user, 'region_change_rejected_admin', 'RegionChangeRequests', target_id=req.id)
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
