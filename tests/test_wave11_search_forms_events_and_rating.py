"""Wave 11 tests: FIO search & stable pick_uid, 2-step camp preview, editable camp form,
manifest registration, universal event page, and weighted rating module."""

from __future__ import annotations

import os
import re
import tempfile
import unittest
from uuid import uuid4

from fastapi.testclient import TestClient

from src.core.app import create_app
from src.core.crypto import hash_password
from src.core.db import InMemoryCoreStore
from src.core.log_port import LogPortEmitter


class Wave11Tests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.mkdtemp(prefix="test_w11_")
        os.environ["FILE_VAULT_ROOT"] = os.path.join(self._tmpdir, "vault")
        self.store = InMemoryCoreStore()
        self.log_port = LogPortEmitter()

        self.admin_uid = uuid4()
        self.teacher_uid = uuid4()
        self.other_uid = uuid4()
        self.g1, self.g2, self.g3 = uuid4(), uuid4(), uuid4()

        self.store.subjects[self.g1] = {"gid": self.g1, "grade": 10, "region": "Москва", "status": "ACTIVE", "full_name": "Иванов Дмитрий"}
        self.store.subjects[self.g2] = {"gid": self.g2, "grade": 10, "region": "Казань", "status": "ACTIVE", "full_name": "Соколова Елена"}
        self.store.subjects[self.g3] = {"gid": self.g3, "grade": 11, "region": "СПб", "status": "ACTIVE", "full_name": "Морозов Кирилл"}

        self.store.users["admin"] = {
            "user_id": self.admin_uid, "role": "ADMIN", "global_roles": ["SYSTEM_ADMIN"],
            "password_hash": hash_password("Adm1!"), "status": "ACTIVE",
        }
        self.store.users["ivanov"] = {
            "user_id": uuid4(), "role": "APPLICANT", "global_roles": ["STUDENT"],
            "subject_gid": self.g1, "password_hash": hash_password("St1!"), "status": "ACTIVE",
        }
        self.store.users["sokolova"] = {
            "user_id": uuid4(), "role": "APPLICANT", "global_roles": ["STUDENT"],
            "subject_gid": self.g2, "password_hash": hash_password("St2!"), "status": "ACTIVE",
        }
        self.store.users["morozov"] = {
            "user_id": uuid4(), "role": "APPLICANT", "global_roles": ["STUDENT"],
            "subject_gid": self.g3, "password_hash": hash_password("St3!"), "status": "ACTIVE",
        }
        self.store.users["teacher_ok"] = {
            "user_id": self.teacher_uid, "role": "APPLICANT", "global_roles": ["JURY_CHAIR"],
            "password_hash": hash_password("Tch1!"), "status": "ACTIVE",
        }
        self.store.users["teacher_no"] = {
            "user_id": self.other_uid, "role": "APPLICANT", "global_roles": ["JURY_CHAIR"],
            "password_hash": hash_password("Tch2!"), "status": "ACTIVE",
        }

        self.app = create_app(store=self.store, log_port=self.log_port, start_tcp_log_port=False, cookie_secure=False)

    def _login(self, login: str, password: str) -> TestClient:
        c = TestClient(self.app)
        r = c.post("/login", data={"login": login, "password": password})
        self.assertEqual(r.status_code, 200)
        return c

    def test_layer1_fio_search_stable_pick_and_two_step_camp_preview(self) -> None:
        adm = self._login("admin", "Adm1!")
        adm.post("/admin/settings/sync-builtin-modules")
        r = adm.post("/admin/events/create", data={"module_ref": "camp|1.0.0", "title": "Сборы Тест"})
        ev_camp = re.search(r"/admin/camps/([0-9a-f-]{36})", r.text).group(1)

        # Search filters by FIO and keeps pick_uid stable across keystrokes
        r1 = adm.get("/admin/search", params={"q": "Сокол", "fixed_event_id": ev_camp})
        r2 = adm.get("/admin/search", params={"q": "Соколова", "fixed_event_id": ev_camp})
        self.assertIn("Соколова Елена", r1.text)
        self.assertNotIn("Иванов Дмитрий", r1.text)
        p1 = re.search(r'name="pick_uid"\s+value="([^"]+)"', r1.text).group(1)
        p2 = re.search(r'name="pick_uid"\s+value="([^"]+)"', r2.text).group(1)
        self.assertEqual(p1, p2)

        # Record probnik scores and test 2-step preview + confirm with admin-only exclusion reason
        r = adm.post("/admin/events/create", data={"module_ref": "probnik|1.0.0", "title": "Пробник 1"})
        ev_p = str(next(e["event_id"] for e in self.store.events.values() if e["title"] == "Пробник 1"))
        csv_b = "login,score\nivanov,90\nsokolova,95\nmorozov,30\n".encode("utf-8")
        adm.post(f"/admin/events/{ev_p}/import-scores", data={"metric_suffix": "score"}, files={"file": ("p.csv", csv_b, "text/csv")})

        r_camp = adm.get(f"/admin/camps/{ev_camp}")
        mkey = re.search(r'value="((?:ev:[0-9a-f-]+:)?mod\.probnik[^"]+)"', r_camp.text).group(1)
        r_prev = adm.post(f"/admin/camps/{ev_camp}/select-rating/preview", data={"metric_key": mkey, "min_score": "80", "grade": ""})
        self.assertIn("Соколова Елена", r_prev.text)
        self.assertIn("Иванов Дмитрий", r_prev.text)
        self.assertNotIn("Морозов Кирилл", r_prev.text)
        # Nothing added prematurely
        self.assertEqual(len(self.store.camp_applications), 0)

        # Confirm only Sokolova; exclude Ivanov with admin-only reason
        picks = re.findall(r'name="candidate_pick_uids"\s+value="([^"]+)"', r_prev.text)
        self.assertEqual(len(picks), 2)
        adm.post(
            f"/admin/camps/{ev_camp}/select-rating/confirm",
            data={
                "metric_key": mkey,
                "min_score": "80",
                "candidate_pick_uids": picks,
                "selected_pick_uids": [picks[0]],
                f"exclude_reason_{picks[1]}": "Служебная причина исключения",
            },
        )
        self.assertEqual(len(self.store.camp_applications), 1)
        # Verify excluded student cannot see exclusion reason on /me
        st = self._login("ivanov", "St1!")
        self.assertNotIn("Служебная причина исключения", st.get("/me").text)

    def test_layer2_editable_camp_form_and_custom_doc(self) -> None:
        adm = self._login("admin", "Adm1!")
        adm.post("/admin/settings/sync-builtin-modules")
        r = adm.post("/admin/events/create", data={"module_ref": "camp|1.0.0", "title": "Сборы Анкета"})
        ev_camp = re.search(r"/admin/camps/([0-9a-f-]{36})", r.text).group(1)

        adm.post(f"/admin/camps/{ev_camp}/form-config/add-question", data={"label": "Номер рейса", "field_type": "text", "required": "1"})
        adm.post(f"/admin/camps/{ev_camp}/form-config/add-document", data={"label": "Полис ОМС", "required": "1"})
        adm.post(f"/admin/camps/{ev_camp}/form-config/remove-document", data={"doc_key": "school_cert"})

        r_s = adm.get("/admin/search", params={"q": "Соколова", "fixed_event_id": ev_camp})
        pick = re.search(r'name="pick_uid"\s+value="([^"]+)"', r_s.text).group(1)
        adm.post("/admin/manual-add", data={"pick_uid": pick, "event_id": ev_camp, "reason": "Тест"})
        adm.post(f"/admin/camps/{ev_camp}/invite", data={"deadline_text": "до завтра"})

        st = self._login("sokolova", "St2!")
        r_me = st.get(f"/me/camps/{ev_camp}")
        self.assertIn("Номер рейса", r_me.text)
        self.assertIn("Полис ОМС", r_me.text)
        self.assertNotIn("Справка из школы", r_me.text)

        q_name = [x for x in re.findall(r'name="(q_[^"]+)"', r_me.text) if "reys" in x or "nomer" in x][0]
        f_name = [x for x in re.findall(r'name="(file_[^"]+)"', r_me.text) if "polis" in x][0]
        pdf = b"%PDF-1.4\n%%EOF\n"
        r_sub = st.post(
            f"/me/camps/{ev_camp}/submit",
            data={"action": "submit", "q_tshirt_size": "S", "q_dietary_notes": "нет", "q_emergency_contact": "+7", q_name: "SU-100"},
            files={f_name: ("oms.pdf", pdf, "application/pdf")},
        )
        self.assertEqual(r_sub.status_code, 200)
        docs_html = adm.get(f"/admin/camps/{ev_camp}").text
        self.assertNotIn("SU-100", docs_html)  # Wave 21: questionnaire hidden on Docs tab by default
        m_dos = re.search(rf"/admin/camps/{ev_camp}/student/(loc_[a-f0-9]+)", docs_html)
        self.assertIsNotNone(m_dos)
        self.assertIn("SU-100", adm.get(f"/admin/camps/{ev_camp}/student/{m_dos.group(1)}").text)

    def test_layer3_manifest_registration_and_universal_event_page(self) -> None:
        adm = self._login("admin", "Adm1!")
        r_set = adm.get("/admin/settings")
        title_m = re.search(r"<title>(.*?)</title>", r_set.text, re.S)
        self.assertIsNotNone(title_m)
        self.assertNotIn("<div", title_m.group(1))
        self.assertIn('id="modules-section"', r_set.text)

        # Reject PII manifest
        r_bad = adm.post("/admin/settings/modules/register", data={"manifest_yaml": "module_id: bad\nreads:\n  - pii.full_name\n"})
        self.assertEqual(r_bad.status_code, 400)

        # Accept valid manifest
        r_ok = adm.post(
            "/admin/settings/modules/register",
            data={"manifest_yaml": "module_id: custom_tour\nversion: '1.0.0'\ndisplay_name: 'Авторский тур'\nreads:\n  - core.grade\nwrites:\n  - mod.custom_tour.score\n"},
        )
        self.assertEqual(r_ok.status_code, 200)
        self.assertIn("mod_", r_ok.text)

        # Universal event page & staff RBAC
        adm.post("/admin/settings/sync-builtin-modules")
        r = adm.post("/admin/events/create", data={"module_ref": "probnik|1.0.0", "title": "Пробник RBAC"})
        ev_id = re.search(r"/admin/events/([0-9a-f-]{36})", r.text).group(1)
        adm.post(f"/admin/events/{ev_id}/staff/add", data={"user_id": str(self.teacher_uid), "role_code": "JURY"})

        t_ok = self._login("teacher_ok", "Tch1!")
        t_no = self._login("teacher_no", "Tch2!")
        self.assertEqual(t_ok.get(f"/admin/events/{ev_id}").status_code, 200)
        self.assertEqual(t_no.get(f"/admin/events/{ev_id}").status_code, 403)

    def test_layer4_weighted_rating_and_camp_integration(self) -> None:
        adm = self._login("admin", "Adm1!")
        adm.post("/admin/settings/sync-builtin-modules")

        r1 = adm.post("/admin/events/create", data={"module_ref": "probnik|1.0.0", "title": "Тур А"})
        ev1 = re.findall(r"/admin/events/([0-9a-f-]{36})", r1.text)[0]
        r2 = adm.post("/admin/events/create", data={"module_ref": "probnik|1.0.0", "title": "Тур Б"})
        ev2 = [x for x in re.findall(r"/admin/events/([0-9a-f-]{36})", r2.text) if x != ev1][0]

        adm.post(f"/admin/events/{ev1}/import-scores", data={"metric_suffix": "a"}, files={"file": ("a.csv", b"login,score\nivanov,80\nsokolova,60\n", "text/csv")})
        adm.post(f"/admin/events/{ev2}/import-scores", data={"metric_suffix": "b"}, files={"file": ("b.csv", b"login,score\nivanov,60\nsokolova,90\n", "text/csv")})

        r_rat = adm.post("/admin/events/create", data={"module_ref": "rating|1.0.0", "title": "Сводный рейтинг 2027"})
        ev_rat = re.search(r"/admin/ratings/([0-9a-f-]{36})", r_rat.text).group(1)

        page = adm.get(f"/admin/ratings/{ev_rat}").text
        keys = re.findall(r'(?:name="metric_keys"\s+value|<option\s+value)="([^"]+)"', page)
        ka = [k for k in keys if k.endswith("_a")][0]
        kb = [k for k in keys if k.endswith("_b")][0]

        res = adm.post(
            f"/admin/ratings/{ev_rat}/compute",
            data={"metric_keys": [ka, kb], f"weight_{ka}": "0.5", f"weight_{kb}": "1.5"},
        )
        self.assertEqual(res.status_code, 200)
        self.assertIn("165.0", res.text)
        self.assertIn("130.0", res.text)
        self.assertLess(res.text.index("Соколова Елена"), res.text.index("Иванов Дмитрий"))

        csv_r = adm.get(f"/admin/ratings/{ev_rat}/export.csv")
        self.assertEqual(csv_r.status_code, 200)
        self.assertIn("165.0", csv_r.text)


if __name__ == "__main__":
    unittest.main()
