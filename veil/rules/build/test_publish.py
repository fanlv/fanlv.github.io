import random
import re
import unittest

import publish


class EasyListCompatibilityTests(unittest.TestCase):
    def test_exact_rule_is_replaced_with_equivalent_safari_rules(self):
        source = '! Header\n' + publish.EASYLIST_MEDIA_RULE + '\n! End\n'
        filtered, rules = publish.adapt_easylist(source)
        self.assertEqual(filtered, '! Header\n! End\n')
        self.assertEqual(len(rules), 14)
        for rule in rules:
            self.assertEqual(rule['action'], {'type': 'block'})
            self.assertEqual(rule['trigger']['resource-type'], ['media'])
            self.assertEqual(rule['trigger']['load-type'], ['third-party'])

        pattern = publish.EASYLIST_MEDIA_RULE[1:publish.EASYLIST_MEDIA_RULE.rfind('/$')]
        original = re.compile(pattern, re.IGNORECASE)
        alternatives = [re.compile(rule['trigger']['url-filter'], re.IGNORECASE) for rule in rules]
        rng = random.Random(7)
        for _ in range(10000):
            name = 'a' * rng.randrange(7, 17)
            tld = rng.choice(publish.EASYLIST_MEDIA_TLDS + ('com', 'cfdx'))
            left = '1' * rng.randrange(3, 11)
            right = '2' * rng.randrange(3, 11)
            ending = rng.choice(('a', 'Z', 'aa', '3', ''))
            scheme = rng.choice(('http', 'https', 'ftp'))
            url = f'{scheme}://{name}.{tld}/{left}/{right}/{ending}'
            self.assertEqual(bool(original.search(url)), any(p.search(url) for p in alternatives), url)

    def test_other_or_changed_rules_are_not_replaced(self):
        changed = publish.EASYLIST_MEDIA_RULE.replace('$media,third-party', '$script,third-party')
        self.assertEqual(publish.adapt_easylist(changed + '\n'), (changed + '\n', []))

    def test_duplicate_exact_rules_require_review(self):
        text = (publish.EASYLIST_MEDIA_RULE + '\n') * 2
        with self.assertRaises(ValueError):
            publish.adapt_easylist(text)


if __name__ == '__main__':
    unittest.main()
