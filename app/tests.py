import json
import pyotp
from django.contrib.auth.tokens import default_token_generator
from django.core.cache import cache
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase
from django.utils.encoding import force_bytes
from django.utils.http import urlsafe_base64_encode

from app.models import AuditLog, CaseReports, Feedback, Notification, Reports, Users


class SpaEntryTests(TestCase):
    def test_spa_root_serves_react_or_503(self):
        res = self.client.get('/')
        self.assertIn(res.status_code, (200, 503))


class PublicApiTests(TestCase):
    def setUp(self):
        cache.clear()

    def test_metadata_csrf_and_me_unauthenticated(self):
        health_res = self.client.get('/api/health/')
        self.assertEqual(health_res.status_code, 200)
        self.assertEqual(health_res.json()['status'], 'ok')

        meta_res = self.client.get('/api/metadata/')
        self.assertEqual(meta_res.status_code, 200)
        self.assertIn('Yangon', meta_res.json()['regions'])

        csrf_res = self.client.get('/api/auth/csrf/')
        self.assertEqual(csrf_res.status_code, 200)
        self.assertIn('csrfToken', csrf_res.json())

        me_res = self.client.get('/api/auth/me/')
        self.assertEqual(me_res.status_code, 200)
        self.assertFalse(me_res.json()['authenticated'])

    def test_report_crime_uuid_media_auth_and_feedback(self):
        png_bytes = (
            b'\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01'
            b'\x08\x02\x00\x00\x00\x90wS\xde\x00\x00\x00\x0cIDATx\x9cc`\x00\x00'
            b'\x00\x02\x00\x01H\xaf\xa4q\x00\x00\x00\x00IEND\xaeB`\x82'
        )
        img = SimpleUploadedFile('evidence.png', png_bytes, content_type='image/png')
        bad_file = SimpleUploadedFile('malware.exe', b'MZ...', content_type='application/octet-stream')

        res = self.client.post(
            '/api/reports/',
            {
                'region': 'Yangon',
                'crime_type': 'Theft',
                'description': 'Stolen bicycle near market',
                'evidence_files': [img, bad_file],
            },
        )
        self.assertEqual(res.status_code, 201)
        data = res.json()
        self.assertEqual(data['uploaded_count'], 1)
        self.assertEqual(len(data['warnings']), 1)
        self.assertEqual(Reports.objects.count(), 1)

        # Uploaded filename is UUID-renamed and served via /api/media/
        media_url = data['report']['images'][0]
        self.assertTrue(media_url.startswith('/api/media/evidence/images/'))
        self.assertNotIn('evidence.png', media_url)

        # Unauthenticated media access is blocked
        self.assertEqual(self.client.get(media_url).status_code, 401)

        # Public tracking code lookup works without auth
        tracking_code = data['report']['tracking_code']
        self.assertTrue(tracking_code.startswith('CRR-'))
        track_res = self.client.get(f'/api/reports/track/{tracking_code}/')
        self.assertEqual(track_res.status_code, 200)
        self.assertEqual(track_res.json()['report']['regionname'], 'Yangon')

        # Password reset request returns generic 200
        reset_res = self.client.post(
            '/api/auth/password-reset/',
            data=json.dumps({'email': 'nobody@example.com'}),
            content_type='application/json',
        )
        self.assertEqual(reset_res.status_code, 200)

        fb_res = self.client.post(
            '/api/feedback/',
            data=json.dumps({'name': 'Alice', 'email': 'alice@example.com', 'message': 'Great portal'}),
            content_type='application/json',
        )
        self.assertEqual(fb_res.status_code, 201)
        self.assertEqual(Feedback.objects.count(), 1)

    def test_login_rate_limiting(self):
        for _ in range(10):
            res = self.client.post(
                '/api/auth/login/',
                data=json.dumps({'username': 'nobody', 'password': 'wrong'}),
                content_type='application/json',
            )
            self.assertEqual(res.status_code, 401)

        blocked = self.client.post(
            '/api/auth/login/',
            data=json.dumps({'username': 'nobody', 'password': 'wrong'}),
            content_type='application/json',
        )
        self.assertEqual(blocked.status_code, 429)


class RoleWorkflowTests(TestCase):
    def setUp(self):
        cache.clear()
        self.constable = Users.objects.create_user(
            username='constable1',
            password='Password123!',
            email='c1@example.com',
            policeid=1001,
            rank='Constable',
            state='Yangon',
            city='Yangon',
            station='Station 1',
        )
        self.supervisor = Users.objects.create_user(
            username='super1',
            password='Password123!',
            email='s1@example.com',
            policeid=2001,
            rank='Superintendent',
            state='Yangon',
            city='Yangon',
            station='Station 1',
        )
        self.admin = Users.objects.create_user(
            username='admin1',
            password='Password123!',
            email='a1@example.com',
            policeid=9001,
            rank='Admin',
            state='Yangon',
            city='Yangon',
            station='Station 1',
        )

    def _api_login(self, username, password='Password123!'):
        return self.client.post(
            '/api/auth/login/',
            data=json.dumps({'username': username, 'password': password}),
            content_type='application/json',
        )

    def test_case_assignment_take_update_and_chiefofficer(self):
        report = Reports.objects.create(
            regionname='Yangon',
            crimetype='Assault',
            description='Incident at downtown',
            status='Pending',
        )

        # Supervisor assigns report to constable
        self.assertEqual(self._api_login('super1').status_code, 200)
        sup_reports = self.client.get('/api/supervisor/regional-reports/')
        self.assertEqual(sup_reports.status_code, 200)
        self.assertEqual(len(sup_reports.json()['reports']), 1)
        self.assertEqual(len(sup_reports.json()['officers']), 1)

        assign_res = self.client.post(
            '/api/supervisor/assign-case/',
            data=json.dumps({'report_id': report.id, 'officer_id': self.constable.id}),
            content_type='application/json',
        )
        self.assertEqual(assign_res.status_code, 200)
        report.refresh_from_db()
        self.assertEqual(report.assignedpolice_id, self.constable.id)
        self.assertEqual(report.assigned_by_id, self.supervisor.id)
        self.assertIsNotNone(report.casedate)
        self.assertEqual(report.status, 'Assigned')

        # Constable views assigned cases, takes it, and updates it
        self.assertEqual(self._api_login('constable1').status_code, 200)
        assigned_res = self.client.get('/api/officer/assigned-cases/')
        self.assertEqual(assigned_res.status_code, 200)
        self.assertEqual(len(assigned_res.json()['assigned_cases']), 1)

        take_res = self.client.post(
            '/api/officer/take-case/',
            data=json.dumps({'report_id': report.id}),
            content_type='application/json',
        )
        self.assertEqual(take_res.status_code, 201)
        case_id = take_res.json()['case']['id']
        self.assertEqual(take_res.json()['case']['chiefofficer'], 'super1')

        update_res = self.client.post(
            f'/api/officer/cases/{case_id}/',
            {
                'suspects': 'John Doe',
                'culprit': 'John Doe',
                'casedescription': 'Case investigated and closed.',
                'confirmed': 'true',
            },
        )
        self.assertEqual(update_res.status_code, 200)
        case = CaseReports.objects.get(id=case_id)
        report.refresh_from_db()
        self.assertTrue(case.confirmed)
        self.assertEqual(report.status, 'Resolved')
        self.assertTrue(AuditLog.objects.filter(action='case_updated').exists())

    def test_two_tier_change_request_admin_crud_feedback_and_audit(self):
        self._api_login('constable1')
        self.assertEqual(self.client.get('/api/admin/users/').status_code, 403)

        self.assertEqual(
            self.client.post(
                '/api/profile/region-change/',
                data=json.dumps({'state': 'Mandalay', 'city': 'Mandalay', 'station': 'Station 2'}),
                content_type='application/json',
            ).status_code,
            201,
        )
        self.assertEqual(
            self.client.post(
                '/api/profile/rank-change/',
                data=json.dumps({'new_rank': 'Sub-Inspector'}),
                content_type='application/json',
            ).status_code,
            201,
        )

        self._api_login('super1')
        pending = self.client.get('/api/supervisor/change-requests/').json()
        reg_id = pending['region_requests'][0]['id']
        rnk_id = pending['rank_requests'][0]['id']
        self.assertEqual(self.client.post(f'/api/supervisor/change-requests/region/{reg_id}/accept/').status_code, 200)
        self.assertEqual(self.client.post(f'/api/supervisor/change-requests/rank/{rnk_id}/accept/').status_code, 200)

        self._api_login('admin1')
        self.assertEqual(
            self.client.post(
                '/api/admin/requests/',
                data=json.dumps({'request_type': 'region', 'request_id': reg_id, 'action': 'apply'}),
                content_type='application/json',
            ).status_code,
            200,
        )
        self.assertEqual(
            self.client.post(
                '/api/admin/requests/',
                data=json.dumps({'request_type': 'rank', 'request_id': rnk_id, 'action': 'apply'}),
                content_type='application/json',
            ).status_code,
            200,
        )

        self.constable.refresh_from_db()
        self.assertEqual(self.constable.state, 'Mandalay')
        self.assertEqual(self.constable.rank, 'Sub-Inspector')

        # Weak password rejected
        weak_res = self.client.post(
            '/api/admin/users/',
            data=json.dumps({
                'username': 'weakuser',
                'password': '123',
                'rank': 'Inspector',
            }),
            content_type='application/json',
        )
        self.assertEqual(weak_res.status_code, 400)

        # Valid user CRUD
        create_res = self.client.post(
            '/api/admin/users/',
            data=json.dumps({
                'username': 'inspector1',
                'password': 'StrongPassword123!',
                'email': 'i1@example.com',
                'policeid': '3001',
                'rank': 'Inspector',
                'state': 'Yangon',
                'city': 'Yangon',
                'station': 'Station 1',
            }),
            content_type='application/json',
        )
        self.assertEqual(create_res.status_code, 201)
        new_uid = create_res.json()['user']['id']

        edit_res = self.client.put(
            f'/api/admin/users/{new_uid}/',
            data=json.dumps({'city': 'Insein'}),
            content_type='application/json',
        )
        self.assertEqual(edit_res.status_code, 200)
        self.assertEqual(edit_res.json()['user']['city'], 'Insein')

        del_res = self.client.delete(f'/api/admin/users/{new_uid}/')
        self.assertEqual(del_res.status_code, 200)

        # Feedback inbox & audit logs
        fb = Feedback.objects.create(name='Bob', email='bob@example.com', message='Test')
        fb_list = self.client.get('/api/admin/feedback/').json()
        self.assertEqual(len(fb_list['feedback']), 1)
        self.assertEqual(self.client.post(f'/api/admin/feedback/{fb.id}/resolve/').status_code, 200)
        fb.refresh_from_db()
        self.assertTrue(fb.resolved)

        audit_res = self.client.get('/api/admin/audit-logs/')
        self.assertEqual(audit_res.status_code, 200)
        self.assertGreater(len(audit_res.json()['logs']), 0)

    def test_profile_update_and_password_change(self):
        self.assertEqual(self._api_login('constable1').status_code, 200)

        # Duplicate email rejected
        dup_res = self.client.post(
            '/api/profile/update/',
            data=json.dumps({'first_name': 'John', 'last_name': 'Doe', 'email': 's1@example.com'}),
            content_type='application/json',
        )
        self.assertEqual(dup_res.status_code, 400)

        # Valid profile update
        ok_res = self.client.post(
            '/api/profile/update/',
            data=json.dumps({'first_name': 'John', 'last_name': 'Doe', 'email': 'john.doe@example.com'}),
            content_type='application/json',
        )
        self.assertEqual(ok_res.status_code, 200)
        self.assertEqual(ok_res.json()['user']['first_name'], 'John')
        self.assertEqual(ok_res.json()['user']['email'], 'john.doe@example.com')

        # Wrong current password rejected
        bad_pw = self.client.post(
            '/api/profile/password/',
            data=json.dumps({'current_password': 'WrongPassword!', 'new_password': 'NewStrongPassword123!'}),
            content_type='application/json',
        )
        self.assertEqual(bad_pw.status_code, 400)

        # Valid password change keeps session active and updates password
        ok_pw = self.client.post(
            '/api/profile/password/',
            data=json.dumps({'current_password': 'Password123!', 'new_password': 'NewStrongPassword123!'}),
            content_type='application/json',
        )
        self.assertEqual(ok_pw.status_code, 200)
        self.assertTrue(self.client.get('/api/auth/me/').json()['authenticated'])
        self.constable.refresh_from_db()
        self.assertTrue(self.constable.check_password('NewStrongPassword123!'))

    def test_media_object_auth_dashboard_notes_and_csv_export(self):
        png_bytes = (
            b'\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01'
            b'\x08\x02\x00\x00\x00\x90wS\xde\x00\x00\x00\x0cIDATx\x9cc`\x00\x00'
            b'\x00\x02\x00\x01H\xaf\xa4q\x00\x00\x00\x00IEND\xaeB`\x82'
        )
        img = SimpleUploadedFile('ev.png', png_bytes, content_type='image/png')
        rep_res = self.client.post(
            '/api/reports/',
            {'region': 'Mandalay', 'crime_type': 'Theft', 'description': '=CMD() test', 'evidence_files': [img]},
        )
        self.assertEqual(rep_res.status_code, 201)
        media_url = rep_res.json()['report']['images'][0]
        report_id = rep_res.json()['report']['id']

        # Constable in Yangon cannot view Mandalay evidence (403)
        self._api_login('constable1')
        self.assertEqual(self.client.get(media_url).status_code, 403)

        # Admin can view any evidence (200) and export CSV safely
        self._api_login('admin1')
        self.assertEqual(self.client.get(media_url).status_code, 200)
        summary_res = self.client.get('/api/dashboard/summary/')
        self.assertEqual(summary_res.status_code, 200)
        self.assertGreater(len(summary_res.json()['kpis']), 0)

        # Off-duty officer cannot be assigned a case
        self.constable.duty_status = 'Off Duty'
        self.constable.save(update_fields=['duty_status'])
        blocked_assign = self.client.post(
            '/api/supervisor/assign-case/',
            data=json.dumps({'report_id': report_id, 'officer_id': self.constable.id}),
            content_type='application/json',
        )
        self.assertEqual(blocked_assign.status_code, 400)
        self.constable.duty_status = 'On Duty'
        self.constable.save(update_fields=['duty_status'])

        csv_res = self.client.get('/api/admin/reports/export/')
        self.assertEqual(csv_res.status_code, 200)
        self.assertIn("'=CMD() test", csv_res.content.decode('utf-8'))

        # Assign to constable1, take case, and add timestamped note
        self.client.post(
            '/api/supervisor/assign-case/',
            data=json.dumps({'report_id': report_id, 'officer_id': self.constable.id}),
            content_type='application/json',
        )
        self._api_login('constable1')
        take_res = self.client.post(
            '/api/officer/take-case/',
            data=json.dumps({'report_id': report_id}),
            content_type='application/json',
        )
        case_id = take_res.json()['case']['id']
        note_res = self.client.post(
            f'/api/officer/cases/{case_id}/notes/',
            data=json.dumps({'note': 'Interviewed witness'}),
            content_type='application/json',
        )
        self.assertEqual(note_res.status_code, 201)
        cases_res = self.client.get('/api/officer/cases/')
        self.assertEqual(len(cases_res.json()['cases'][0]['notes']), 1)

        # Duty status & case escalation
        duty_res = self.client.post(
            '/api/profile/duty-status/',
            data=json.dumps({'duty_status': 'On Patrol'}),
            content_type='application/json',
        )
        self.assertEqual(duty_res.status_code, 200)
        self.assertEqual(duty_res.json()['user']['duty_status'], 'On Patrol')

        esc_res = self.client.post(
            f'/api/officer/cases/{case_id}/escalate/',
            data=json.dumps({'reason': 'Suspect armed, need backup'}),
            content_type='application/json',
        )
        self.assertEqual(esc_res.status_code, 200)
        self.assertTrue(esc_res.json()['case']['escalated'])

    def test_2fa_notifications_and_password_reset_confirm(self):
        self.assertEqual(self._api_login('constable1').status_code, 200)

        # Setup & enable 2FA
        setup_res = self.client.get('/api/profile/2fa/setup/')
        self.assertEqual(setup_res.status_code, 200)
        secret = setup_res.json()['secret']

        code = pyotp.TOTP(secret).now()
        enable_res = self.client.post(
            '/api/profile/2fa/enable/',
            data=json.dumps({'otp_code': code}),
            content_type='application/json',
        )
        self.assertEqual(enable_res.status_code, 200)
        self.assertTrue(enable_res.json()['totp_enabled'])

        # Notification created for enabling 2FA
        notif_res = self.client.get('/api/notifications/')
        self.assertEqual(notif_res.status_code, 200)
        self.assertGreaterEqual(notif_res.json()['unread_count'], 1)
        self.assertEqual(
            self.client.post(
                '/api/notifications/mark-read/',
                data=json.dumps({'all': True}),
                content_type='application/json',
            ).status_code,
            200,
        )
        self.assertEqual(self.client.get('/api/notifications/').json()['unread_count'], 0)

        # Logout & login with 2FA challenge
        self.client.post('/api/auth/logout/')
        step1 = self._api_login('constable1')
        self.assertEqual(step1.status_code, 200)
        self.assertTrue(step1.json().get('requires_2fa'))

        step2 = self.client.post(
            '/api/auth/login/verify-2fa/',
            data=json.dumps({'otp_code': pyotp.TOTP(secret).now()}),
            content_type='application/json',
        )
        self.assertEqual(step2.status_code, 200)
        self.assertEqual(step2.json()['user']['username'], 'constable1')

        # Disable 2FA
        dis_res = self.client.post(
            '/api/profile/2fa/disable/',
            data=json.dumps({'password': 'Password123!'}),
            content_type='application/json',
        )
        self.assertEqual(dis_res.status_code, 200)
        self.assertFalse(dis_res.json()['totp_enabled'])

        # Password reset confirm
        self.constable.refresh_from_db()
        uid = urlsafe_base64_encode(force_bytes(self.constable.pk))
        token = default_token_generator.make_token(self.constable)
        confirm_res = self.client.post(
            '/api/auth/password-reset/confirm/',
            data=json.dumps({'uid': uid, 'token': token, 'new_password': 'ResetPassword123!'}),
            content_type='application/json',
        )
        self.assertEqual(confirm_res.status_code, 200)
        self.constable.refresh_from_db()
        self.assertTrue(self.constable.check_password('ResetPassword123!'))

    def test_active_sessions_and_termination(self):
        # Log in from two separate clients
        client_a = self.client
        client_b = self.client_class()
        self.assertEqual(client_a.post(
            '/api/auth/login/',
            data=json.dumps({'username': 'constable1', 'password': 'Password123!'}),
            content_type='application/json',
            HTTP_USER_AGENT='Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0',
        ).status_code, 200)
        self.assertEqual(client_b.post(
            '/api/auth/login/',
            data=json.dumps({'username': 'constable1', 'password': 'Password123!'}),
            content_type='application/json',
            HTTP_USER_AGENT='Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Safari/604.1',
        ).status_code, 200)

        sessions_res = client_a.get('/api/profile/sessions/')
        self.assertEqual(sessions_res.status_code, 200)
        sessions = sessions_res.json()['sessions']
        self.assertEqual(len(sessions), 2)
        current = next(s for s in sessions if s['is_current'])
        other = next(s for s in sessions if not s['is_current'])

        # Cannot terminate own current session
        self.assertEqual(client_a.post(f"/api/profile/sessions/{current['id']}/terminate/").status_code, 400)

        # Terminate other device session
        term_res = client_a.post(f"/api/profile/sessions/{other['id']}/terminate/")
        self.assertEqual(term_res.status_code, 200)
        self.assertEqual(len(client_a.get('/api/profile/sessions/').json()['sessions']), 1)
        # Other client is now logged out
        self.assertFalse(client_b.get('/api/auth/me/').json()['authenticated'])

    def test_high_rank_request_scope_and_supervisor_reassign(self):
        # Superintendent submits a rank change request -> cannot see or self-approve it
        self.assertEqual(self._api_login('super1').status_code, 200)
        req_res = self.client.post(
            '/api/profile/rank-change/',
            data=json.dumps({'new_rank': 'Director General'}),
            content_type='application/json',
        )
        self.assertEqual(req_res.status_code, 201)
        req_id = req_res.json()['id']

        sup_list = self.client.get('/api/supervisor/change-requests/').json()
        self.assertEqual(len(sup_list['rank_requests']), 0)
        self.assertEqual(
            self.client.post(f'/api/supervisor/change-requests/rank/{req_id}/accept/').status_code,
            404,
        )

        # Admin sees pending high-rank request directly in /api/admin/requests/
        self.assertEqual(self._api_login('admin1').status_code, 200)
        admin_list = self.client.get('/api/admin/requests/').json()
        self.assertTrue(any(r['id'] == req_id for r in admin_list['rank_requests']))
