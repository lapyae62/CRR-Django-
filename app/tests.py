import json
from django.core.cache import cache
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase

from app.models import AuditLog, CaseReports, Feedback, Reports, Users


class LegacyViewTests(TestCase):
    def test_legacy_pages(self):
        self.assertEqual(self.client.get('/legacy/').status_code, 200)
        self.assertEqual(self.client.get('/legacy/contact/').status_code, 200)
        self.assertEqual(self.client.get('/legacy/about/').status_code, 200)


class PublicApiTests(TestCase):
    def setUp(self):
        cache.clear()

    def test_metadata_csrf_and_me_unauthenticated(self):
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
