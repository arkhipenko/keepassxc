/*
 *  Copyright (C) 2026 KeePassXC Team <team@keepassxc.org>
 *
 *  This program is free software: you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation, either version 2 or (at your option)
 *  version 3 of the License.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#include "TestPwGenerator.h"

#include "core/Config.h"
#include "core/pwgen/PwGenerator.h"
#include "core/pwgen/PwProfiles.h"
#include "core/pwgen/QualityEstimation.h"
#include "crypto/Crypto.h"

#include <QBuffer>
#include <QRegularExpression>
#include <QSet>
#include <QTest>

#include <cmath>

QTEST_GUILESS_MAIN(TestPwGenerator)

namespace
{
    PwProfile charSetProfile(const QString& chars, int length)
    {
        PwProfile p;
        p.generatorType = PwProfile::GeneratorType::CharSet;
        p.charSet = PwCharSet(chars);
        p.length = length;
        return p;
    }

    PwProfile patternProfile(const QString& pattern)
    {
        PwProfile p;
        p.generatorType = PwProfile::GeneratorType::Pattern;
        p.pattern = pattern;
        return p;
    }

    QString generate(const PwProfile& profile, PwGenerator::Error* error = nullptr)
    {
        QString password;
        const auto e = PwGenerator::generate(password, profile);
        if (error) {
            *error = e;
        }
        return password;
    }

    bool onlyFrom(const QString& password, const QString& chars)
    {
        for (const QChar ch : password) {
            if (!chars.contains(ch)) {
                return false;
            }
        }
        return true;
    }
} // namespace

void TestPwGenerator::initTestCase()
{
    QVERIFY(Crypto::init());
    QLocale::setDefault(QLocale::c());
    QVERIFY(m_tempDir.isValid());
    Config::createConfigFromFile(m_tempDir.filePath("config.ini"), {});
}

void TestPwGenerator::testCharSet()
{
    PwCharSet pcs(QStringLiteral("abca"));
    QCOMPARE(pcs.size(), 3);
    QCOMPARE(pcs.toString(), QStringLiteral("abc"));
    QVERIFY(pcs.contains('b'));
    QVERIFY(!pcs.contains('d'));

    pcs.add(QChar(0)); // Never added
    QCOMPARE(pcs.size(), 3);

    QVERIFY(!pcs.removeIfAllExist(QStringLiteral("cd")));
    QCOMPARE(pcs.size(), 3);
    QVERIFY(pcs.removeIfAllExist(QStringLiteral("ca")));
    QCOMPARE(pcs.toString(), QStringLiteral("b"));

    QCOMPARE(PwCharSet::Latin1S.size(), 16 * 6 - 2);
    QVERIFY(!PwCharSet::Latin1S.contains(QChar(0xA0)));
    QVERIFY(!PwCharSet::Latin1S.contains(QChar(0xAD)));

    PwCharSet ids;
    QVERIFY(ids.addCharSet('H'));
    QCOMPARE(ids.toString(), PwCharSet::UpperHex);
    QVERIFY(!ids.addCharSet('q'));

    QCOMPARE(PwCharSet(QStringLiteral("abc")), PwCharSet(QStringLiteral("cba")));
    QVERIFY(PwCharSet(QStringLiteral("abc")) != PwCharSet(QStringLiteral("abd")));
}

void TestPwGenerator::testCharSetPacking()
{
    PwProfile p;
    p.charSet = PwCharSet(PwCharSet::UpperCase + PwCharSet::Digits + "-" + " " + PwCharSet::Latin1S + "@");
    // '@' is in the special group, but the special group is not complete
    QCOMPARE(p.charSetRanges(), QStringLiteral("U_D__m_s_H"));
    QCOMPARE(p.charSetAdditional(), QStringLiteral("@"));

    PwProfile q;
    q.setCharSet(p.charSetRanges(), p.charSetAdditional());
    QCOMPARE(q.charSet, p.charSet);

    // The default profile of KeePass 2.x
    PwProfile def;
    QCOMPARE(def.length, 20);
    QCOMPARE(def.charSetRanges(), QStringLiteral("ULD_______"));
    QCOMPARE(def.charSetAdditional(), QString());
}

void TestPwGenerator::testCharSetGeneration()
{
    for (int i = 0; i < 50; ++i) {
        const QString pw = generate(charSetProfile(PwCharSet::Digits, 32));
        QCOMPARE(pw.size(), 32);
        QVERIFY(onlyFrom(pw, PwCharSet::Digits));
    }

    // Length 0 gives an empty password and no error
    PwGenerator::Error e;
    QCOMPARE(generate(charSetProfile(PwCharSet::Digits, 0), &e), QString());
    QCOMPARE(e, PwGenerator::Error::Success);

    // All characters of the set are used
    QSet<QChar> seen;
    for (int i = 0; i < 200; ++i) {
        for (const QChar ch : generate(charSetProfile(QStringLiteral("abc"), 10))) {
            seen.insert(ch);
        }
    }
    QCOMPARE(seen.size(), 3);
}

void TestPwGenerator::testCharSetErrors()
{
    PwGenerator::Error e;
    QCOMPARE(generate(charSetProfile(QString(), 5), &e), QString());
    QCOMPARE(e, PwGenerator::Error::TooFewCharacters);

    QCOMPARE(generate(charSetProfile(QStringLiteral("ab\t"), 5), &e), QString());
    QCOMPARE(e, PwGenerator::Error::InvalidCharSet);

    QString surrogate = QStringLiteral("ab");
    surrogate.append(QChar(0xD83D));
    QCOMPARE(generate(charSetProfile(surrogate, 5), &e), QString());
    QCOMPARE(e, PwGenerator::Error::InvalidCharSet);

    PwProfile custom;
    custom.generatorType = PwProfile::GeneratorType::Custom;
    QCOMPARE(generate(custom, &e), QString());
    QCOMPARE(e, PwGenerator::Error::UnknownAlgorithm);

    QVERIFY(PwGenerator::errorToString(PwGenerator::Error::InvalidPattern, true).contains("pattern"));
}

void TestPwGenerator::testNoRepeat()
{
    PwProfile p = charSetProfile(PwCharSet::Digits, 10);
    p.noRepeatingCharacters = true;
    for (int i = 0; i < 20; ++i) {
        const QString pw = generate(p);
        QCOMPARE(QSet<QChar>(pw.begin(), pw.end()).size(), 10);
    }

    p.length = 11;
    PwGenerator::Error e;
    QCOMPARE(generate(p, &e), QString());
    QCOMPARE(e, PwGenerator::Error::TooFewCharacters);

    PwProfile pattern = patternProfile(QStringLiteral("d{10}"));
    pattern.noRepeatingCharacters = true;
    const QString pw = generate(pattern);
    QCOMPARE(QSet<QChar>(pw.begin(), pw.end()).size(), 10);

    pattern.pattern = QStringLiteral("d{11}");
    QCOMPARE(generate(pattern, &e), QString());
    QCOMPARE(e, PwGenerator::Error::TooFewCharacters);
}

void TestPwGenerator::testExclusions()
{
    PwProfile p = charSetProfile(PwCharSet::UpperCase + PwCharSet::LowerCase + PwCharSet::Digits + "|", 200);
    p.excludeLookAlike = true;
    p.excludeCharacters = QStringLiteral("abc");
    QVERIFY(p.hasSecurityReducingOption());
    for (int i = 0; i < 20; ++i) {
        const QString pw = generate(p);
        QCOMPARE(pw.size(), 200);
        for (const QChar ch : PwCharSet::LookAlike + "abc") {
            QVERIFY(!pw.contains(ch));
        }
    }

    // The exclusions also apply to patterns, also to escaped characters
    PwProfile pattern = patternProfile(QStringLiteral("\\0"));
    pattern.excludeLookAlike = true;
    PwGenerator::Error e;
    QCOMPARE(generate(pattern, &e), QString());
    QCOMPARE(e, PwGenerator::Error::TooFewCharacters);

    QVERIFY(!PwProfile().hasSecurityReducingOption());
}

void TestPwGenerator::testPattern_data()
{
    QTest::addColumn<QString>("pattern");
    QTest::addColumn<QString>("regex");

    QTest::newRow("upper and digits") << "u{4}d{3}" << "^[A-Z]{4}[0-9]{3}$";
    QTest::newRow("all placeholders")
        << "aAUcCzdhHlLupbsSvVZ"
        << "^[a-z0-9][a-zA-Z0-9][A-Z0-9][b-df-hj-np-tv-z][b-df-hj-np-tv-zB-DF-HJ-NP-TV-Z][B-DF-HJ-NP-TV-Z][0-9][0-9a-f]"
           "[0-9A-F][a-z][a-zA-Z][A-Z][,.;:][\\[\\]{}()<>][!-/:-@\\[-`{-~]\\S[aeiou][aeiouAEIOU][AEIOU]$";
        // ('S' is any printable ASCII except space)
    QTest::newRow("escaped") << "\\{\\u\\}d" << "^\\{u\\}[0-9]$";
    QTest::newRow("custom set") << "[ad]{30}" << "^[a-z0-9]{30}$";
    QTest::newRow("custom set with removal") << "[d^\\1\\2\\3\\4\\5\\6\\7\\8\\9]{8}" << "^0{8}$";
    QTest::newRow("custom set remove group") << "[A^l]{30}" << "^[A-Z0-9]{30}$";
    QTest::newRow("zero count") << "u{0}d" << "^[0-9]$";
    QTest::newRow("latin-1") << "x{5}" << "^[\\x{A1}-\\x{AC}\\x{AE}-\\x{FF}]{5}$";
    QTest::newRow("mac address") << "H\\2\\-HH\\-HH\\-HH\\-HH\\-HH" << "^[0-9A-F]2(-[0-9A-F]{2}){5}$";
    QTest::newRow("empty") << "" << "^$";
}

void TestPwGenerator::testPattern()
{
    QFETCH(QString, pattern);
    QFETCH(QString, regex);

    const QRegularExpression re(regex);
    QVERIFY(re.isValid());
    for (int i = 0; i < 20; ++i) {
        PwGenerator::Error e;
        const QString pw = generate(patternProfile(pattern), &e);
        QCOMPARE(e, PwGenerator::Error::Success);
        QVERIFY2(re.match(pw).hasMatch(), qPrintable(pw));
    }
}

void TestPwGenerator::testPatternErrors_data()
{
    QTest::addColumn<QString>("pattern");
    QTest::addColumn<int>("error");

    const int invalidPattern = static_cast<int>(PwGenerator::Error::InvalidPattern);
    QTest::newRow("unknown placeholder") << "dq" << invalidPattern;
    QTest::newRow("open custom set") << "[ad" << invalidPattern;
    QTest::newRow("unknown in custom set") << "[aq]" << invalidPattern;
    QTest::newRow("two carets") << "[a^d^l]" << invalidPattern;
    QTest::newRow("trailing backslash") << "d\\" << invalidPattern;
    QTest::newRow("empty count") << "d{}" << invalidPattern;
    QTest::newRow("open count") << "d{3" << invalidPattern;
    QTest::newRow("bad count") << "d{3a}" << invalidPattern;
    QTest::newRow("count too large") << "d{99999999999}" << invalidPattern;
    QTest::newRow("tab") << "\\\t" << static_cast<int>(PwGenerator::Error::InvalidCharSet);
    QTest::newRow("empty custom set") << "[]" << static_cast<int>(PwGenerator::Error::TooFewCharacters);
}

void TestPwGenerator::testPatternErrors()
{
    QFETCH(QString, pattern);
    QFETCH(int, error);

    PwGenerator::Error e;
    QCOMPARE(generate(patternProfile(pattern), &e), QString());
    QCOMPARE(static_cast<int>(e), error);
}

void TestPwGenerator::testPatternPermute()
{
    PwProfile p = patternProfile(QStringLiteral("u{10}d{10}"));
    p.patternPermutePassword = true;

    bool changedOrder = false;
    const QRegularExpression unpermuted(QStringLiteral("^[A-Z]{10}[0-9]{10}$"));
    for (int i = 0; i < 20; ++i) {
        const QString pw = generate(p);
        QCOMPARE(pw.size(), 20);
        int upper = 0;
        int digits = 0;
        for (const QChar ch : pw) {
            upper += ch.isUpper() ? 1 : 0;
            digits += ch.isDigit() ? 1 : 0;
        }
        QCOMPARE(upper, 10);
        QCOMPARE(digits, 10);
        changedOrder = changedOrder || !unpermuted.match(pw).hasMatch();
    }
    QVERIFY(changedOrder);
}

void TestPwGenerator::testUserEntropy()
{
    const QByteArray entropy(32, 'x');
    QString a;
    QString b;
    QCOMPARE(PwGenerator::generate(a, charSetProfile(PwCharSet::LowerCase, 30), entropy), PwGenerator::Error::Success);
    QCOMPARE(PwGenerator::generate(b, charSetProfile(PwCharSet::LowerCase, 30), entropy), PwGenerator::Error::Success);
    QCOMPARE(a.size(), 30);
    // The system random source is mixed in: the same user entropy gives different passwords
    QVERIFY(a != b);
}

void TestPwGenerator::testPlaceholders()
{
    QVERIFY(PwGenerator::hasPlaceholderVariant(QStringLiteral("ab{TITLE}")));
    QVERIFY(!PwGenerator::hasPlaceholderVariant(QStringLiteral("ab{NOPLACEHOLDER}")));
    QVERIFY(!PwGenerator::hasPlaceholderVariant(QStringLiteral("abc")));
    QVERIFY(PwGenerator::hasPlaceholderVariant(QStringLiteral("x{{TITLE}}y")));
    QVERIFY(PwGenerator::hasPlaceholderVariant(QStringLiteral("{S:attribute}")));
    QVERIFY(PwGenerator::hasPlaceholderVariant(QStringLiteral("a{b{DT_YEAR}c}d")));
    // Nested braces that are not a placeholder (no warning about the depth)
    QVERIFY(!PwGenerator::hasPlaceholderVariant(QStringLiteral("{{x}}")));
    QVERIFY(!PwGenerator::hasPlaceholderVariant(QStringLiteral("{a{b}c}{")));

    // A pattern that always gives a placeholder: the question decides
    const PwProfile p = patternProfile(QStringLiteral("\\{\\T\\I\\T\\L\\E\\}"));
    int asked = 0;
    QString error;
    bool acceptAlways = false;
    QString pw = PwGenerator::generateAcceptable(
        p,
        {},
        &error,
        [&asked](const QString&) {
            ++asked;
            return asked >= 3; // Refuse twice, then accept
        },
        &acceptAlways);
    QCOMPARE(pw, QStringLiteral("{TITLE}"));
    QCOMPARE(asked, 3);
    QVERIFY(acceptAlways);
    QVERIFY(error.isEmpty());

    // Once accepted, no question is asked
    pw = PwGenerator::generateAcceptable(
        p,
        {},
        &error,
        [&asked](const QString&) {
            ++asked;
            return false;
        },
        &acceptAlways);
    QCOMPARE(pw, QStringLiteral("{TITLE}"));
    QCOMPARE(asked, 3);

    // Without a question the password is accepted
    QCOMPARE(PwGenerator::generateAcceptable(p, {}, &error), QStringLiteral("{TITLE}"));

    // An error is reported
    QCOMPARE(PwGenerator::generateAcceptable(patternProfile("q"), {}, &error), QString());
    QVERIFY(error.contains("pattern"));
}

void TestPwGenerator::testDeriveFromPassword()
{
    const PwProfile p = PwProfile::deriveFromPassword(QStringLiteral("aB3-xä#Ж"));
    QCOMPARE(p.generatorType, PwProfile::GeneratorType::CharSet);
    QCOMPARE(p.length, 8);
    QCOMPARE(p.charSetRanges(), QStringLiteral("ULDS_m___H"));
    QCOMPARE(p.charSetAdditional(), QString(QChar(0x416)));

    const PwProfile empty = PwProfile::deriveFromPassword(QString());
    QCOMPARE(empty.length, 0);
    QCOMPARE(empty.charSet.size(), 0);
}

void TestPwGenerator::testBuiltInProfiles()
{
    const auto& profiles = PwProfiles::builtInProfiles();
    QCOMPARE(profiles.size(), 4);
    QCOMPARE(profiles[0].name, QStringLiteral("Hex Key - 40-Bit (built-in)"));
    QCOMPARE(profiles[0].pattern, QStringLiteral("H{10}"));
    QCOMPARE(profiles[1].pattern, QStringLiteral("H{32}"));
    QCOMPARE(profiles[2].pattern, QStringLiteral("H{64}"));
    QCOMPARE(profiles[3].name, QStringLiteral("MAC Address (built-in)"));

    QVERIFY(PwProfiles::isBuiltInProfile(QStringLiteral("mac address")));
    QVERIFY(PwProfiles::isBuiltInProfile(QStringLiteral("Hex Key - 128-Bit (built-in)")));
    QVERIFY(!PwProfiles::isBuiltInProfile(QStringLiteral("Mine")));

    QCOMPARE(generate(profiles[2]).size(), 64);
}

void TestPwGenerator::testProfileStorage()
{
    PwProfile a = patternProfile(QStringLiteral("u{3}"));
    a.name = QStringLiteral("Profile 10");
    a.patternPermutePassword = true;
    PwProfile b = charSetProfile(PwCharSet::Digits + "ä", 7);
    b.name = QStringLiteral("Profile 9");
    b.collectUserEntropy = true;
    b.noRepeatingCharacters = true;
    b.excludeLookAlike = true;
    b.excludeCharacters = QStringLiteral("12");
    PwProfile builtInName = a;
    builtInName.name = QStringLiteral("MAC Address");

    PwProfiles::setUserProfiles({a, b, builtInName});
    const auto user = PwProfiles::userProfiles();
    QCOMPARE(user.size(), 2);
    // Natural sort order
    QCOMPARE(user[0], b);
    QCOMPARE(user[1], a);

    const auto all = PwProfiles::allProfiles();
    QCOMPARE(all.size(), 6);
    QVERIFY(PwProfiles::findProfile(all, QStringLiteral("profile 9"), Qt::CaseInsensitive) >= 0);
    QCOMPARE(PwProfiles::findProfile(all, QStringLiteral("profile 9"), Qt::CaseSensitive), -1);

    // The profile for new entries is the KeePass default until it is set
    QCOMPARE(PwProfiles::autoGeneratedProfile(), PwProfile());
    PwProfiles::setAutoGeneratedProfile(b);
    PwProfile expected = b;
    expected.name.clear();
    QCOMPARE(PwProfiles::autoGeneratedProfile(), expected);

    PwProfiles::setUserProfiles({});
    QVERIFY(PwProfiles::userProfiles().isEmpty());
    PwProfiles::setAutoGeneratedProfile(PwProfile());
}

void TestPwGenerator::testKeePassConfigImport()
{
    const QByteArray xml = R"(<?xml version="1.0" encoding="utf-8"?>
<Configuration xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <Meta><PreferUserConfiguration>true</PreferUserConfiguration></Meta>
  <Application><TriggerSystem><Triggers /></TriggerSystem></Application>
  <PasswordGenerator>
    <AutoGeneratedPasswordsProfile>
      <GeneratorType>CharSet</GeneratorType>
      <Length>32</Length>
      <CharSetRanges>ULD_____B_</CharSetRanges>
    </AutoGeneratedPasswordsProfile>
    <UserProfiles>
      <Profile>
        <Name>Bank PIN</Name>
        <GeneratorType>Pattern</GeneratorType>
        <Length>20</Length>
        <CharSetRanges>ULD_______</CharSetRanges>
        <Pattern>d{6}</Pattern>
        <PatternPermutePassword>true</PatternPermutePassword>
        <NoRepeatingCharacters>true</NoRepeatingCharacters>
      </Profile>
      <Profile>
        <Name>Website</Name>
        <GeneratorType>CharSet</GeneratorType>
        <CollectUserEntropy>true</CollectUserEntropy>
        <Length>16</Length>
        <CharSetRanges>_LD_______</CharSetRanges>
        <CharSetAdditional>@#</CharSetAdditional>
        <ExcludeLookAlike>true</ExcludeLookAlike>
        <ExcludeCharacters>xyz</ExcludeCharacters>
        <Unknown>ignored</Unknown>
      </Profile>
      <Profile>
        <Name>Plugin</Name>
        <GeneratorType>Custom</GeneratorType>
        <Length>20</Length>
        <CustomAlgorithmUuid>AAAAAAAAAAAAAAAAAAAAAA==</CustomAlgorithmUuid>
      </Profile>
    </UserProfiles>
  </PasswordGenerator>
</Configuration>
)";

    QBuffer buffer;
    buffer.setData(xml);
    QVERIFY(buffer.open(QIODevice::ReadOnly));
    const auto result = PwProfiles::readKeePassConfig(&buffer);
    QVERIFY2(result.errorString.isEmpty(), qPrintable(result.errorString));

    QVERIFY(result.hasAutoProfile);
    QCOMPARE(result.autoProfile.length, 32);
    QCOMPARE(result.autoProfile.charSet,
             PwCharSet(PwCharSet::UpperCase + PwCharSet::LowerCase + PwCharSet::Digits + PwCharSet::Brackets));

    QCOMPARE(result.userProfiles.size(), 2);
    const PwProfile& pin = result.userProfiles[0];
    QCOMPARE(pin.name, QStringLiteral("Bank PIN"));
    QCOMPARE(pin.generatorType, PwProfile::GeneratorType::Pattern);
    QCOMPARE(pin.pattern, QStringLiteral("d{6}"));
    QVERIFY(pin.patternPermutePassword);
    QVERIFY(pin.noRepeatingCharacters);
    QVERIFY(!pin.excludeLookAlike);

    const PwProfile& web = result.userProfiles[1];
    QCOMPARE(web.name, QStringLiteral("Website"));
    QVERIFY(web.collectUserEntropy);
    QCOMPARE(web.length, 16);
    QCOMPARE(web.charSet, PwCharSet(PwCharSet::LowerCase + PwCharSet::Digits + "@#"));
    QVERIFY(web.excludeLookAlike);
    QCOMPARE(web.excludeCharacters, QStringLiteral("xyz"));

    QCOMPARE(result.skippedProfiles, QStringList{QStringLiteral("Plugin")});

    // Not a KeePass configuration
    QBuffer other;
    other.setData("<Other/>");
    QVERIFY(other.open(QIODevice::ReadOnly));
    QVERIFY(!PwProfiles::readKeePassConfig(&other).errorString.isEmpty());

    QBuffer broken;
    broken.setData("<Configuration><PasswordGenerator>");
    QVERIFY(broken.open(QIODevice::ReadOnly));
    QVERIFY(!PwProfiles::readKeePassConfig(&broken).errorString.isEmpty());
}

void TestPwGenerator::testQualityEstimation_data()
{
    QTest::addColumn<QString>("password");
    QTest::addColumn<int>("bits");

    // Values worked out by hand from the KeePass 2.x algorithm:
    // one lower-case letter costs log2(26) = 4.70 bits
    QTest::newRow("empty") << "" << 0;
    QTest::newRow("one letter") << "a" << 5;
    // two different lower-case letters: 2 * log2(26) = 9.40
    QTest::newRow("two letters") << "ab" << 10;
    // popular passwords: log2(number of popular passwords of that length)
    // (3577 of length 6, 1195 of length 5, 1958 of length 8)
    QTest::newRow("popular 6") << "secret" << 12;
    QTest::newRow("popular 5") << "hello" << 11;
    QTest::newRow("popular 8") << "password" << 11;
}

void TestPwGenerator::testQualityEstimation()
{
    QFETCH(QString, password);
    QFETCH(int, bits);

    QCOMPARE(static_cast<int>(QualityEstimation::estimatePasswordBits(password)), bits);
}
