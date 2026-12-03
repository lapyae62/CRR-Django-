from django.urls import path
from app import api_views

urlpatterns = [
    path('metadata/', api_views.api_metadata, name='api_metadata'),
    path('media/<path:file_path>', api_views.api_media, name='api_media'),

    path('auth/csrf/', api_views.api_csrf, name='api_csrf'),
    path('auth/login/', api_views.api_login, name='api_login'),
    path('auth/logout/', api_views.api_logout, name='api_logout'),
    path('auth/me/', api_views.api_me, name='api_me'),

    path('reports/', api_views.api_report_crime, name='api_report_crime'),
    path('feedback/', api_views.api_feedback, name='api_feedback'),

    path('profile/requests/', api_views.api_profile_requests, name='api_profile_requests'),
    path('profile/region-change/', api_views.api_request_region_change, name='api_request_region_change'),
    path('profile/rank-change/', api_views.api_request_rank_change, name='api_request_rank_change'),

    path('officer/regional-reports/', api_views.api_officer_regional_reports, name='api_officer_regional_reports'),
    path('officer/assigned-cases/', api_views.api_officer_assigned_cases, name='api_officer_assigned_cases'),
    path('officer/take-case/', api_views.api_officer_take_case, name='api_officer_take_case'),
    path('officer/cases/', api_views.api_officer_cases, name='api_officer_cases'),
    path('officer/cases/<int:case_id>/', api_views.api_officer_case_detail, name='api_officer_case_detail'),

    path('supervisor/regional-reports/', api_views.api_supervisor_regional_reports, name='api_supervisor_regional_reports'),
    path('supervisor/assign-case/', api_views.api_supervisor_assign_case, name='api_supervisor_assign_case'),
    path('supervisor/change-requests/', api_views.api_supervisor_change_requests, name='api_supervisor_change_requests'),
    path(
        'supervisor/change-requests/<str:request_type>/<int:request_id>/<str:action>/',
        api_views.api_supervisor_process_request,
        name='api_supervisor_process_request',
    ),

    path('admin/reports/', api_views.api_admin_reports, name='api_admin_reports'),
    path('admin/users/', api_views.api_admin_users, name='api_admin_users'),
    path('admin/users/<int:user_id>/', api_views.api_admin_user_detail, name='api_admin_user_detail'),
    path('admin/requests/', api_views.api_admin_requests, name='api_admin_requests'),
    path('admin/feedback/', api_views.api_admin_feedback, name='api_admin_feedback'),
    path('admin/feedback/<int:feedback_id>/resolve/', api_views.api_admin_feedback_resolve, name='api_admin_feedback_resolve'),
    path('admin/audit-logs/', api_views.api_admin_audit_logs, name='api_admin_audit_logs'),
]
