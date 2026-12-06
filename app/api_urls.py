from django.urls import path
from app import api_views

urlpatterns = [
    path('health/', api_views.api_health, name='api_health'),
    path('metadata/', api_views.api_metadata, name='api_metadata'),
    path('media/<path:file_path>', api_views.api_media, name='api_media'),

    path('auth/csrf/', api_views.api_csrf, name='api_csrf'),
    path('auth/login/', api_views.api_login, name='api_login'),
    path('auth/login/verify-2fa/', api_views.api_verify_2fa, name='api_verify_2fa'),
    path('auth/logout/', api_views.api_logout, name='api_logout'),
    path('auth/me/', api_views.api_me, name='api_me'),
    path('auth/password-reset/', api_views.api_password_reset_request, name='api_password_reset_request'),
    path('auth/password-reset/confirm/', api_views.api_password_reset_confirm, name='api_password_reset_confirm'),

    path('notifications/', api_views.api_notifications, name='api_notifications'),
    path('notifications/mark-read/', api_views.api_notifications_mark_read, name='api_notifications_mark_read'),

    path('dashboard/summary/', api_views.api_dashboard_summary, name='api_dashboard_summary'),

    path('reports/', api_views.api_report_crime, name='api_report_crime'),
    path('reports/track/<str:tracking_code>/', api_views.api_track_report, name='api_track_report'),
    path('feedback/', api_views.api_feedback, name='api_feedback'),

    path('profile/update/', api_views.api_profile_update, name='api_profile_update'),
    path('profile/password/', api_views.api_profile_password, name='api_profile_password'),
    path('profile/duty-status/', api_views.api_duty_status, name='api_duty_status'),
    path('profile/2fa/setup/', api_views.api_2fa_setup, name='api_2fa_setup'),
    path('profile/2fa/enable/', api_views.api_2fa_enable, name='api_2fa_enable'),
    path('profile/2fa/disable/', api_views.api_2fa_disable, name='api_2fa_disable'),
    path('profile/sessions/', api_views.api_profile_sessions, name='api_profile_sessions'),
    path('profile/sessions/<int:session_id>/terminate/', api_views.api_profile_session_terminate, name='api_profile_session_terminate'),
    path('profile/sessions/terminate-others/', api_views.api_profile_sessions_terminate_others, name='api_profile_sessions_terminate_others'),
    path('profile/requests/', api_views.api_profile_requests, name='api_profile_requests'),
    path('profile/region-change/', api_views.api_request_region_change, name='api_request_region_change'),
    path('profile/rank-change/', api_views.api_request_rank_change, name='api_request_rank_change'),

    path('officer/regional-reports/', api_views.api_officer_regional_reports, name='api_officer_regional_reports'),
    path('officer/assigned-cases/', api_views.api_officer_assigned_cases, name='api_officer_assigned_cases'),
    path('officer/take-case/', api_views.api_officer_take_case, name='api_officer_take_case'),
    path('officer/cases/', api_views.api_officer_cases, name='api_officer_cases'),
    path('officer/cases/<int:case_id>/', api_views.api_officer_case_detail, name='api_officer_case_detail'),
    path('officer/cases/<int:case_id>/notes/', api_views.api_officer_case_note, name='api_officer_case_note'),
    path('officer/cases/<int:case_id>/escalate/', api_views.api_officer_case_escalate, name='api_officer_case_escalate'),

    path('supervisor/regional-reports/', api_views.api_supervisor_regional_reports, name='api_supervisor_regional_reports'),
    path('supervisor/assign-case/', api_views.api_supervisor_assign_case, name='api_supervisor_assign_case'),
    path('supervisor/reassign-case/', api_views.api_supervisor_reassign_case, name='api_supervisor_reassign_case'),
    path('supervisor/change-requests/', api_views.api_supervisor_change_requests, name='api_supervisor_change_requests'),
    path(
        'supervisor/change-requests/<str:request_type>/<int:request_id>/<str:action>/',
        api_views.api_supervisor_process_request,
        name='api_supervisor_process_request',
    ),

    path('admin/reports/', api_views.api_admin_reports, name='api_admin_reports'),
    path('admin/reports/export/', api_views.api_admin_reports_export, name='api_admin_reports_export'),
    path('admin/users/', api_views.api_admin_users, name='api_admin_users'),
    path('admin/users/<int:user_id>/', api_views.api_admin_user_detail, name='api_admin_user_detail'),
    path('admin/requests/', api_views.api_admin_requests, name='api_admin_requests'),
    path('admin/feedback/', api_views.api_admin_feedback, name='api_admin_feedback'),
    path('admin/feedback/<int:feedback_id>/resolve/', api_views.api_admin_feedback_resolve, name='api_admin_feedback_resolve'),
    path('admin/audit-logs/', api_views.api_admin_audit_logs, name='api_admin_audit_logs'),
    path('admin/audit-logs/export/', api_views.api_admin_audit_logs_export, name='api_admin_audit_logs_export'),
]
