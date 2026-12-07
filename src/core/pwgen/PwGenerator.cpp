/*
 *  Copyright (C) 2026 KeePassXC Team <team@keepassxc.org>
 *  Based on KeePass 2.x, Copyright (C) 2003-2026 Dominik Reichl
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

#include "PwGenerator.h"

#include <QCoreApplication>

#include <limits>

#include "core/EntryPlaceholders.h"
#include "crypto/CryptoHash.h"
#include "crypto/Random.h"
#include "crypto/SymmetricCipher.h"

namespace
{
    // Upper limit of attempts for a password without placeholder variants
    constexpr int MaxAcceptAttempts = 10000;

    QString tr(const char* text)
    {
        return QCoreApplication::translate("PwGenerator", text);
    }

    /**
     * ChaCha20 random stream with a key from the system random source,
     * optionally mixed with user entropy (as KeePass 2.x does).
     */
    class RandomStream
    {
    public:
        explicit RandomStream(const QByteArray& userEntropy)
        {
            QByteArray key = randomGen()->randomArray(128);
            if (!userEntropy.isEmpty()) {
                QByteArray hash = CryptoHash::hash(userEntropy, CryptoHash::Sha512);
                for (int i = 0; i < hash.size(); ++i) {
                    key[i] = static_cast<char>(key[i] ^ hash[i]);
                }
                hash.fill('\0');
            }
            QByteArray keyHash = CryptoHash::hash(key, CryptoHash::Sha512);
            key.fill('\0');
            m_ok = m_cipher.init(SymmetricCipher::ChaCha20, SymmetricCipher::Encrypt, keyHash.left(32), keyHash.mid(32, 12));
            keyHash.fill('\0');
        }

        bool isValid() const
        {
            return m_ok;
        }

        quint64 nextUInt64()
        {
            QByteArray buf(8, '\0');
            if (!m_ok || !m_cipher.process(buf)) {
                // Fall back to the system random source; this must not happen
                m_ok = false;
                buf = randomGen()->randomArray(8);
            }
            quint64 v = 0;
            for (int i = 7; i >= 0; --i) {
                v = (v << 8) | static_cast<quint8>(buf[i]);
            }
            return v;
        }

        // Uniform random number in [0, maxExcl)
        quint64 nextUInt64(quint64 maxExcl)
        {
            if (maxExcl == 0) {
                return 0;
            }
            quint64 gen;
            quint64 rem;
            do {
                gen = nextUInt64();
                rem = gen % maxExcl;
            } while ((gen - rem) > (std::numeric_limits<quint64>::max() - (maxExcl - 1)));
            return rem;
        }

    private:
        SymmetricCipher m_cipher;
        bool m_ok = false;
    };

    QChar generateCharacter(const PwCharSet& charSet, RandomStream& random)
    {
        const int cc = charSet.size();
        if (cc == 0) {
            return QChar(0);
        }
        return charSet.at(static_cast<int>(random.nextUInt64(static_cast<quint64>(cc))));
    }

    bool prepareCharSet(PwCharSet& charSet, const PwProfile& profile)
    {
        for (int i = 0; i < charSet.size(); ++i) {
            const QChar ch = charSet.at(i);
            if (ch.unicode() == 0 || ch == '\t' || ch == '\r' || ch == '\n' || ch.isSurrogate()) {
                return false;
            }
        }
        if (profile.excludeLookAlike) {
            charSet.remove(PwCharSet::LookAlike);
        }
        if (!profile.excludeCharacters.isEmpty()) {
            charSet.remove(profile.excludeCharacters);
        }
        return true;
    }

    void shuffle(QString& v, RandomStream& random)
    {
        for (int i = v.size() - 1; i >= 1; --i) {
            const int j = static_cast<int>(random.nextUInt64(static_cast<quint64>(i + 1)));
            const QChar t = v[i];
            v[i] = v[j];
            v[j] = t;
        }
    }

    PwGenerator::Error generateCharSet(QString& out, const PwProfile& profile, RandomStream& random)
    {
        out.clear();
        if (profile.length <= 0) {
            return PwGenerator::Error::Success;
        }

        PwCharSet pcs(profile.charSet.toString());
        if (!prepareCharSet(pcs, profile)) {
            return PwGenerator::Error::InvalidCharSet;
        }

        QString v;
        v.reserve(profile.length);
        for (int i = 0; i < profile.length; ++i) {
            const QChar ch = generateCharacter(pcs, random);
            if (ch.unicode() == 0) {
                v.fill(QChar(0));
                return PwGenerator::Error::TooFewCharacters;
            }
            v.append(ch);
            if (profile.noRepeatingCharacters) {
                pcs.remove(ch);
            }
        }
        out = v;
        v.fill(QChar(0));
        return PwGenerator::Error::Success;
    }

    class CharStream
    {
    public:
        explicit CharStream(const QString& s)
            : m_s(s)
        {
        }

        QChar read()
        {
            if (m_pos >= m_s.size()) {
                return QChar(0);
            }
            return m_s[m_pos++];
        }

        QChar peek() const
        {
            if (m_pos >= m_s.size()) {
                return QChar(0);
            }
            return m_s[m_pos];
        }

    private:
        const QString& m_s;
        int m_pos = 0;
    };

    bool readCustomCharSet(CharStream& cs, PwCharSet& out)
    {
        bool add = true;
        while (true) {
            QChar ch = cs.read();
            if (ch.unicode() == 0) {
                return false;
            }
            if (ch == ']') {
                break;
            }
            if (ch == '\\') {
                ch = cs.read();
                if (ch.unicode() == 0) {
                    return false;
                }
                if (add) {
                    out.add(ch);
                } else {
                    out.remove(ch);
                }
            } else if (ch == '^') {
                if (add) {
                    add = false;
                } else {
                    return false; // '^' changes the mode only once
                }
            } else {
                PwCharSet pcs;
                if (!pcs.addCharSet(ch)) {
                    return false;
                }
                if (add) {
                    out.add(pcs.toString());
                } else {
                    out.remove(pcs.toString());
                }
            }
        }
        return true;
    }

    // Returns -1 for an invalid count
    int readCount(CharStream& cs)
    {
        if (cs.read() != '{') {
            return -1;
        }
        const QChar first = cs.peek();
        if (first < '0' || first > '9') {
            return -1;
        }
        qint64 n = 0;
        while (true) {
            const QChar ch = cs.read();
            if (ch == '}') {
                break;
            }
            if (ch >= '0' && ch <= '9') {
                n = (n * 10) + (ch.unicode() - '0');
                if (n > std::numeric_limits<int>::max()) {
                    return -1;
                }
            } else {
                return -1;
            }
        }
        return static_cast<int>(n);
    }

    PwGenerator::Error generatePattern(QString& out, const PwProfile& profile, RandomStream& random)
    {
        out.clear();
        if (profile.pattern.isEmpty()) {
            return PwGenerator::Error::Success;
        }

        CharStream cs(profile.pattern);
        QString generated;
        PwCharSet pcs;

        auto fail = [&generated](PwGenerator::Error e) {
            generated.fill(QChar(0));
            return e;
        };

        while (true) {
            QChar ch = cs.read();
            if (ch.unicode() == 0) {
                break;
            }

            pcs.clear();
            if (ch == '\\') {
                ch = cs.read();
                if (ch.unicode() == 0) {
                    return fail(PwGenerator::Error::InvalidPattern);
                }
                pcs.add(ch);
            } else if (ch == '[') {
                if (!readCustomCharSet(cs, pcs)) {
                    return fail(PwGenerator::Error::InvalidPattern);
                }
            } else if (!pcs.addCharSet(ch)) {
                return fail(PwGenerator::Error::InvalidPattern);
            }

            int count = 1;
            if (cs.peek() == '{') {
                count = readCount(cs);
                if (count < 0) {
                    return fail(PwGenerator::Error::InvalidPattern);
                }
            }

            for (int i = 0; i < count; ++i) {
                if (!prepareCharSet(pcs, profile)) {
                    return fail(PwGenerator::Error::InvalidCharSet);
                }
                if (profile.noRepeatingCharacters) {
                    pcs.remove(generated);
                }
                const QChar gen = generateCharacter(pcs, random);
                if (gen.unicode() == 0) {
                    return fail(PwGenerator::Error::TooFewCharacters);
                }
                generated.append(gen);
            }
        }

        if (profile.patternPermutePassword) {
            shuffle(generated, random);
        }
        out = generated;
        generated.fill(QChar(0));
        return PwGenerator::Error::Success;
    }
} // namespace

PwGenerator::Error PwGenerator::generate(QString& password, const PwProfile& profile, const QByteArray& userEntropy)
{
    password.clear();

    RandomStream random(userEntropy);
    if (!random.isValid()) {
        return Error::Unknown;
    }

    switch (profile.generatorType) {
    case PwProfile::GeneratorType::CharSet:
        return generateCharSet(password, profile, random);
    case PwProfile::GeneratorType::Pattern:
        return generatePattern(password, profile, random);
    case PwProfile::GeneratorType::Custom:
    default:
        return Error::UnknownAlgorithm;
    }
}

QString PwGenerator::errorToString(Error error, bool withHeader)
{
    const QString header = tr("Failed to generate a password.");
    if (error == Error::Unknown && withHeader) {
        return header;
    }

    QString text;
    switch (error) {
    case Error::TooFewCharacters:
        text = tr("There are too few characters in the character set.");
        break;
    case Error::UnknownAlgorithm:
        text = tr("The password generation algorithm is unknown.");
        break;
    case Error::InvalidCharSet:
        text = tr("The character set is invalid.");
        break;
    case Error::InvalidPattern:
        text = tr("The pattern is invalid.");
        break;
    case Error::Success:
    case Error::Unknown:
    default:
        text = tr("An unknown error occurred.");
        break;
    }

    if (withHeader) {
        return header + QStringLiteral("\n\n") + text;
    }
    return text;
}

bool PwGenerator::hasPlaceholderVariant(const QString& password)
{
    // Only text in braces can be a placeholder
    if (!password.contains('{')) {
        return false;
    }

    // Look for a known placeholder, also inside other braces. A known placeholder
    // always changes the text when it is resolved. The text is not resolved here,
    // because the resolution of nested braces that are not a placeholder does not
    // stop before its depth limit.
    auto matches = EntryPlaceholders::placeholderMatches(password);
    while (matches.hasNext()) {
        const QString match = matches.next().captured();
        const auto type = EntryPlaceholders::placeholderType(match);
        if (type != EntryPlaceholders::PlaceholderType::NotPlaceholder
            && type != EntryPlaceholders::PlaceholderType::Unknown) {
            return true;
        }
        if (hasPlaceholderVariant(match.mid(1, match.size() - 2))) {
            return true;
        }
    }
    return false;
}

QString PwGenerator::generateAcceptable(const PwProfile& profile,
                                        const QByteArray& userEntropy,
                                        QString* errorText,
                                        const AcceptCallback& askAccept,
                                        bool* acceptAlways)
{
    bool localAcceptAlways = false;
    bool& always = acceptAlways ? *acceptAlways : localAcceptAlways;

    for (int attempt = 0; attempt < MaxAcceptAttempts; ++attempt) {
        QString password;
        const Error e = generate(password, profile, userEntropy);
        if (e != Error::Success) {
            if (errorText) {
                *errorText = errorToString(e, true);
            }
            return {};
        }

        if (always || !hasPlaceholderVariant(password)) {
            return password;
        }

        if (profile.generatorType == PwProfile::GeneratorType::CharSet) {
            continue; // Try again without a question
        }

        if (!askAccept || askAccept(password)) {
            always = true;
            return password;
        }
    }

    if (errorText) {
        *errorText = errorToString(Error::Unknown, true);
    }
    return {};
}
