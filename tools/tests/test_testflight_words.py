"""The plain words for signing or an upload to TestFlight that failed for a person's reason, and
none for a log that isn't one of those.

References: .github/workflows/check.yml
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from testflight_words import explain  # noqa: E402

BUNDLE = "org.example.app"


class TestFlightWordsTest(unittest.TestCase):
    def test_a_missing_record_is_said_with_its_fix(self):
        for log in ("Error Domain=ContentDelivery Code=-19232 \"No suitable application records were found. "
                    "Verify your bundle identifier 'org.example.app' is correct.\"",
                    "error: exportArchive: Cannot determine the Apple ID from Bundle ID 'org.example.app' and platform 'IOS'"):
            words = explain(log, BUNDLE)
            self.assertEqual(len(words), 1, log)
            self.assertIn("record isn't in App Store Connect", words[0])
            self.assertIn("New App, with the bundle id org.example.app", words[0])

    def test_a_used_build_number_is_said_with_a_re_run_as_its_fix(self):
        words = explain("The bundle version must be higher than the previously uploaded version: '41.1'.", BUNDLE)
        self.assertEqual(len(words), 1)
        self.assertIn("already has a build with this number", words[0])
        self.assertIn("its attempt, so re-running this job gives a new one", words[0])

    def test_an_agreement_waiting_is_said(self):
        words = explain("You must accept the latest Program License Agreement in App Store Connect.", BUNDLE)
        self.assertEqual(len(words), 1)
        self.assertIn("agreement", words[0])

    def test_a_refused_key_is_said_with_the_role_it_needs(self):
        for log in ("error: exportArchive: Cloud signing permission error",
                    "Error Domain=AppStoreConnect Code=401 \"NOT_AUTHORIZED\" Authentication credentials are missing or invalid.",
                    "error: You do not have required permission to create certificates."):
            words = explain(log, BUNDLE)
            self.assertEqual(len(words), 1, log)
            self.assertIn("refused the job's key", words[0])
            self.assertIn("Admin role", words[0])

    def test_no_certificate_or_profile_is_said_with_where_to_look(self):
        for log in ('error: No signing certificate "iOS Distribution" found',
                    "error: No profiles for 'org.example.app' were found",
                    "You have already reached the maximum allowed number of Apple Development certificates.",
                    "error: Automatic signing cannot update bundle identifier \"org.example.app\".",
                    "error: Provisioning profile \"x\" is Xcode managed, but signing settings require a manually "
                    "managed profile."):
            words = explain(log, BUNDLE)
            self.assertEqual(len(words), 1, log)
            self.assertIn("no certificate or profile", words[0])
            self.assertIn("bundle id org.example.app registered", words[0])

    def test_any_other_log_says_nothing(self):
        self.assertEqual(explain("** EXPORT SUCCEEDED **", BUNDLE), [])
        self.assertEqual(explain("error: Signing for \"App\" requires a development team.", BUNDLE), [])


if __name__ == "__main__":
    unittest.main()
