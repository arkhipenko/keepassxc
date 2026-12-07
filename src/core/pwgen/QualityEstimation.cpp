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

#include "QualityEstimation.h"

#include <QElapsedTimer>
#include <QFile>
#include <QHash>
#include <QMap>
#include <QMutex>
#include <QSet>
#include <QVector>

#include <algorithm>
#include <cmath>
#include <vector>
#include <limits>

#include "core/pwgen/PwCharSet.h"

static void initPwgenResources()
{
    Q_INIT_RESOURCE(pwgen);
}

namespace
{
    namespace PatternID
    {
        constexpr char16_t LowerAlpha = 'L';
        constexpr char16_t UpperAlpha = 'U';
        constexpr char16_t Digit = 'D';
        constexpr char16_t Special = 'S';
        constexpr char16_t Latin1S = 'H';
        constexpr char16_t Other = 'X';
        constexpr char16_t Dictionary = 'W';
        constexpr char16_t Repetition = 'R';
        constexpr char16_t Number = 'N';
        constexpr char16_t DiffSeq = 'C';
        const QString All = QStringLiteral("LUDSHXWRNC");
    } // namespace PatternID

    double log2d(double v)
    {
        return std::log2(v);
    }

    class QeCharType
    {
    public:
        QeCharType(char16_t typeId, const QString& alphabet, bool consecutive)
            : m_typeId(typeId)
            , m_alphabet(alphabet)
            , m_count(alphabet.size())
            , m_first(consecutive ? alphabet.front().unicode() : 0)
            , m_last(consecutive ? alphabet.back().unicode() : 0)
            , m_charSize(log2d(alphabet.size()))
        {
        }

        // A set that holds all characters that are in no other set
        QeCharType(char16_t typeId, int count)
            : m_typeId(typeId)
            , m_count(count)
            , m_charSize(log2d(count))
        {
        }

        char16_t typeId() const
        {
            return m_typeId;
        }
        const QString& alphabet() const
        {
            return m_alphabet;
        }
        int charCount() const
        {
            return m_count;
        }
        double charSize() const
        {
            return m_charSize;
        }

        bool contains(QChar ch) const
        {
            if (m_last != 0) {
                return ch.unicode() >= m_first && ch.unicode() <= m_last;
            }
            return m_alphabet.contains(ch);
        }

    private:
        char16_t m_typeId;
        QString m_alphabet;
        int m_count;
        char16_t m_first = 0;
        char16_t m_last = 0;
        double m_charSize;
    };

    class EntropyEncoder
    {
    public:
        EntropyEncoder(const QString& alphabet, quint64 baseWeight, quint64 charWeight, quint64 occExclThreshold)
            : m_alphabet(alphabet)
            , m_baseWeight(baseWeight)
            , m_charWeight(charWeight)
            , m_occExclThreshold(occExclThreshold)
        {
        }

        void reset()
        {
            m_histogram.clear();
        }

        void write(QChar ch)
        {
            m_histogram[ch.unicode()] += 1;
        }

        double outputSize() const
        {
            quint64 totalWeight = m_baseWeight * static_cast<quint64>(m_alphabet.size());
            for (auto it = m_histogram.cbegin(); it != m_histogram.cend(); ++it) {
                const quint64 u = it.value();
                if (u > m_occExclThreshold) {
                    totalWeight += (u - m_occExclThreshold) * m_charWeight;
                }
            }

            double size = 0.0;
            const double total = static_cast<double>(totalWeight);
            for (auto it = m_histogram.cbegin(); it != m_histogram.cend(); ++it) {
                const quint64 u = it.value();
                quint64 weight = m_baseWeight;
                if (u > m_occExclThreshold) {
                    weight += (u - m_occExclThreshold) * m_charWeight;
                }
                size -= static_cast<double>(u) * log2d(static_cast<double>(weight) / total);
            }
            return size;
        }

    private:
        QString m_alphabet;
        QHash<ushort, quint64> m_histogram;
        quint64 m_baseWeight;
        quint64 m_charWeight;
        quint64 m_occExclThreshold;
    };

    class MultiEntropyEncoder
    {
    public:
        void addEncoder(char16_t typeId, const EntropyEncoder& encoder)
        {
            m_encoders.insert(typeId, encoder);
        }

        void reset()
        {
            for (auto& e : m_encoders) {
                e.reset();
            }
        }

        bool write(char16_t typeId, QChar data)
        {
            auto it = m_encoders.find(typeId);
            if (it == m_encoders.end()) {
                return false;
            }
            it->write(data);
            return true;
        }

        double outputSize() const
        {
            double d = 0.0;
            for (const auto& e : m_encoders) {
                d += e.outputSize();
            }
            return d;
        }

    private:
        QMap<char16_t, EntropyEncoder> m_encoders;
    };

    struct QePatternInstance
    {
        int position;
        int length;
        char16_t patternId;
        double cost;
        const QeCharType* singleCharType;
    };

    using PatternList = QVector<QePatternInstance>;

    struct QePathState
    {
        int position;
        QVector<const QePatternInstance*> path;
    };

    class Data
    {
    public:
        Data()
        {
            QString special = PwCharSet::PrintableAsciiSpecial;
            if (!special.contains(' ')) {
                special += ' ';
            }
            const int nSp = special.size();
            const int nL1S = PwCharSet::Latin1S.size();

            charTypes.append(QeCharType(PatternID::LowerAlpha, PwCharSet::LowerCase, true));
            charTypes.append(QeCharType(PatternID::UpperAlpha, PwCharSet::UpperCase, true));
            charTypes.append(QeCharType(PatternID::Digit, PwCharSet::Digits, true));
            charTypes.append(QeCharType(PatternID::Special, special, false));
            charTypes.append(QeCharType(PatternID::Latin1S, PwCharSet::Latin1S, false));
            charTypes.append(QeCharType(PatternID::Other, 0x10000 - (2 * 26) - 10 - nSp - nL1S));

            loadPopularPasswords();
        }

        const QeCharType* charType(QChar ch) const
        {
            const int n = charTypes.size();
            for (int i = 0; i < (n - 1); ++i) {
                if (charTypes[i].contains(ch)) {
                    return &charTypes[i];
                }
            }
            return &charTypes[n - 1];
        }

        bool isPopular(const QString& lowerWord, quint64* dictSize) const
        {
            auto it = popular.constFind(lowerWord.size());
            if (it == popular.constEnd()) {
                if (dictSize) {
                    *dictSize = 0;
                }
                return false;
            }
            if (dictSize) {
                *dictSize = static_cast<quint64>(it->size());
            }
            return it->contains(lowerWord);
        }

        QVector<QeCharType> charTypes;
        QHash<int, QSet<QString>> popular;
        int popularMaxLength = 0;

    private:
        void loadPopularPasswords()
        {
            initPwgenResources();
            QFile file(QStringLiteral(":/pwgen/MostPopularPasswords.txt"));
            if (!file.open(QIODevice::ReadOnly)) {
                return;
            }
            const QString data = QString::fromUtf8(file.readAll());
            QString word;
            for (int i = 0; i <= data.size(); ++i) {
                const QChar ch = (i == data.size()) ? QChar(' ') : data[i];
                if (ch.isSpace()) {
                    if (!word.isEmpty()) {
                        popular[word.size()].insert(word);
                        popularMaxLength = qMax(popularMaxLength, static_cast<int>(word.size()));
                        word.clear();
                    }
                } else {
                    word.append(ch.toLower());
                }
            }
        }
    };

    const Data& data()
    {
        static QMutex mutex;
        static Data* instance = nullptr;
        QMutexLocker locker(&mutex);
        if (!instance) {
            instance = new Data();
        }
        return *instance;
    }

    QChar decodeLeetChar(QChar leet)
    {
        const ushort c = leet.unicode();
        if (c >= 0xC0 && c <= 0xC6) {
            return 'a';
        }
        if (c >= 0xC8 && c <= 0xCB) {
            return 'e';
        }
        if (c >= 0xCC && c <= 0xCF) {
            return 'i';
        }
        if (c >= 0xD2 && c <= 0xD6) {
            return 'o';
        }
        if (c >= 0xD9 && c <= 0xDC) {
            return 'u';
        }
        if (c >= 0xE0 && c <= 0xE6) {
            return 'a';
        }
        if (c >= 0xE8 && c <= 0xEB) {
            return 'e';
        }
        if (c >= 0xEC && c <= 0xEF) {
            return 'i';
        }
        if (c >= 0xF2 && c <= 0xF6) {
            return 'o';
        }
        if (c >= 0xF9 && c <= 0xFC) {
            return 'u';
        }

        switch (c) {
        case '4':
        case '@':
        case '?':
        case '^':
        case 0xAA:
            return 'a';
        case '8':
        case 0xDF:
            return 'b';
        case '(':
        case '{':
        case '[':
        case '<':
        case 0xA2:
        case 0xA9:
        case 0xC7:
        case 0xE7:
            return 'c';
        case 0xD0:
        case 0xF0:
            return 'd';
        case '3':
        case 0x20AC:
        case '&':
        case 0xA3:
            return 'e';
        case '6':
        case '9':
            return 'g';
        case '#':
            return 'h';
        case '1':
        case '!':
        case '|':
        case 0xA1:
        case 0xA6:
            return 'i';
        case 0xD1:
        case 0xF1:
            return 'n';
        case '0':
        case '*':
        case 0xA4: // Currency
        case 0xB0: // Degree
        case 0xD8:
        case 0xF8:
            return 'o';
        case 0xAE:
            return 'r';
        case '$':
        case '5':
        case 0xA7:
            return 's';
        case '+':
        case '7':
            return 't';
        case 0xB5:
            return 'u';
        case '%':
        case 0xD7:
            return 'x';
        case 0xA5:
        case 0xDD:
        case 0xFD:
        case 0xFF:
            return 'y';
        case '2':
            return 'z';
        default:
            return leet;
        }
    }

    int hammingDist(const QString& a, int offsetA, const QString& b, int offsetB, int length)
    {
        int dist = 0;
        for (int i = 0; i < length; ++i) {
            if (a[offsetA + i] != b[offsetB + i]) {
                ++dist;
            }
        }
        return dist;
    }

    bool evalAddPopularPasswordPattern(const Data& d,
                                       QVector<PatternList>& patterns,
                                       const QString& password,
                                       int i,
                                       const QString& sub,
                                       double costPerMod)
    {
        quint64 dictSize = 0;
        if (!d.isPopular(sub, &dictSize)) {
            return false;
        }

        const int n = sub.size();
        const int dist = hammingDist(sub, 0, password, i, n);

        double cost = log2d(static_cast<double>(dictSize));

        // cost += log2(n binom dist)
        const int k = qMin(dist, n - dist);
        for (int j = n; j > (n - k); --j) {
            cost += log2d(j);
        }
        for (int j = k; j >= 2; --j) {
            cost -= log2d(j);
        }

        cost += costPerMod * static_cast<double>(dist);

        patterns[i].append(QePatternInstance{i, n, PatternID::Dictionary, cost, nullptr});
        return true;
    }

    void findPopularPasswords(const Data& d, const QString& password, QVector<PatternList>& patterns)
    {
        const int n = password.size();
        QString lower(n, QChar(0));
        QString leet(n, QChar(0));
        for (int i = 0; i < n; ++i) {
            const QChar ch = password[i];
            lower[i] = ch.toLower();
            leet[i] = decodeLeetChar(ch).toLower();
        }

        const QChar erased(0);
        const int maxLen = qMin(n, d.popularMaxLength);
        for (int subLen = maxLen; subLen >= 3; --subLen) {
            if (!d.popular.contains(subLen)) {
                continue;
            }

            for (int i = 0; i <= (n - subLen); ++i) {
                bool hasErased = false;
                for (int j = i; j < i + subLen; ++j) {
                    if (lower[j] == erased) {
                        hasErased = true;
                        break;
                    }
                }
                if (hasErased) {
                    continue;
                }

                if (!evalAddPopularPasswordPattern(d, patterns, password, i, lower.mid(i, subLen), 0.0)) {
                    if (evalAddPopularPasswordPattern(d, patterns, password, i, leet.mid(i, subLen), 1.5)) {
                        for (int j = i; j < i + subLen; ++j) {
                            lower[j] = erased; // Not leet
                        }
                    }
                } else {
                    for (int j = i; j < i + subLen; ++j) {
                        lower[j] = erased;
                    }
                }
            }
        }

        lower.fill(QChar(0));
        leet.fill(QChar(0));
    }

    bool partsEqual(const char16_t* v, int x1, int x2, int length)
    {
        const char16_t* a = v + x1;
        const char16_t* b = v + x2;
        for (int i = 0; i < length; ++i) {
            if (a[i] != b[i]) {
                return false;
            }
        }
        return true;
    }

    void erasePart(char16_t* v, int i, int n, char16_t& erased)
    {
        for (int j = 0; j < n; ++j) {
            v[i + j] = erased;
            --erased;
        }
    }

    void findRepetitions(const QString& password, QVector<PatternList>& patterns)
    {
        const int n = password.size();
        // A plain array: this search takes time proportional to the cube of the length
        std::vector<char16_t> buffer(password.utf16(), password.utf16() + n);
        char16_t* v = buffer.data();
        char16_t erased = 0xFFFF;

        for (int m = (n / 2); m >= 3; --m) {
            for (int x1 = 0; x1 <= (n - (2 * m)); ++x1) {
                bool foundRep = false;
                for (int x2 = (x1 + m); x2 <= (n - m); ++x2) {
                    if (partsEqual(v, x1, x2, m)) {
                        const double cost = log2d(x1 + 1) + log2d(m);
                        patterns[x2].append(QePatternInstance{x2, m, PatternID::Repetition, cost, nullptr});
                        erasePart(v, x2, m, erased);
                        foundRep = true;
                    }
                }
                if (foundRep) {
                    erasePart(v, x1, m, erased);
                }
            }
        }

        std::fill(buffer.begin(), buffer.end(), char16_t(0));
    }

    void addNumberPattern(QVector<PatternList>& patterns, const QString& number, int i)
    {
        if (number.size() <= 2) {
            return;
        }

        int zeros = 0;
        for (const QChar ch : number) {
            if (ch != '0') {
                break;
            }
            ++zeros;
        }

        double cost = log2d(zeros + 1);
        if (zeros < number.size()) {
            bool ok = false;
            const double d = number.mid(zeros).toDouble(&ok);
            if (!ok) {
                return;
            }
            cost += log2d(d);
        }

        patterns[i].append(QePatternInstance{i, static_cast<int>(number.size()), PatternID::Number, cost, nullptr});
    }

    void findNumbers(const QString& password, QVector<PatternList>& patterns)
    {
        const int n = password.size();
        QString number;
        for (int i = 0; i < n; ++i) {
            const QChar ch = password[i];
            if (ch >= '0' && ch <= '9') {
                number.append(ch);
            } else {
                addNumberPattern(patterns, number, i - number.size());
                number.clear();
            }
        }
        addNumberPattern(patterns, number, n - number.size());
    }

    void findDiffSeqs(const Data& d, const QString& password, QVector<PatternList>& patterns)
    {
        const int n = password.size();
        int diff = std::numeric_limits<int>::max();
        int p = 0;

        for (int i = 1; i <= n; ++i) {
            const int cur = (i == n) ? std::numeric_limits<int>::min()
                                     : (static_cast<int>(password[i].unicode()) - static_cast<int>(password[i - 1].unicode()));
            if (cur != diff) {
                if ((i - p) >= 3) { // At least 3 characters
                    const QeCharType* ct = d.charType(password[p]);
                    const double cost = ct->charSize() + log2d(i - p - 1);
                    patterns[p].append(QePatternInstance{p, i - p, PatternID::DiffSeq, cost, nullptr});
                }
                diff = cur;
                p = i - 1;
            }
        }
    }

    double computePathCost(const QVector<const QePatternInstance*>& path,
                           const QString& password,
                           EntropyEncoder& patternEncoder,
                           MultiEntropyEncoder& dataEncoder)
    {
        patternEncoder.reset();
        for (const auto* pi : path) {
            patternEncoder.write(QChar(pi->patternId));
        }
        const double patternCost = patternEncoder.outputSize();

        dataEncoder.reset();
        double dataCost = 0.0;
        for (const auto* pi : path) {
            const QeCharType* tChar = pi->singleCharType;
            if (tChar) {
                const QChar ch = password[pi->position];
                if (!dataEncoder.write(tChar->typeId(), ch)) {
                    dataCost += pi->cost;
                }
            } else {
                dataCost += pi->cost;
            }
        }
        dataCost += dataEncoder.outputSize();

        return patternCost + dataCost;
    }
} // namespace

bool QualityEstimation::isPopularPassword(const QString& lowerCaseWord)
{
    return data().isPopular(lowerCaseWord, nullptr);
}

quint32 QualityEstimation::estimatePasswordBits(const QString& password)
{
    if (password.isEmpty()) {
        return 0;
    }

    const Data& d = data();
    const int n = password.size();

    QVector<PatternList> patterns(n);
    for (int i = 0; i < n; ++i) {
        const QeCharType* ct = d.charType(password[i]);
        patterns[i].append(QePatternInstance{i, 1, ct->typeId(), ct->charSize(), ct});
    }

    findRepetitions(password, patterns);
    findNumbers(password, patterns);
    findDiffSeqs(d, password, patterns);
    findPopularPasswords(d, password, patterns);

    // The encoders are local: the estimation may run in more than one thread
    EntropyEncoder patternEncoder(PatternID::All, 0, 1, 0);
    MultiEntropyEncoder dataEncoder;
    for (int i = 0; i < (d.charTypes.size() - 1); ++i) {
        // Let m be the alphabet size. Two equal characters must cost at least as
        // much as one character; this gives the weight w = sqrt(m).
        const auto w = static_cast<quint64>(std::sqrt(static_cast<double>(d.charTypes[i].charCount())));
        dataEncoder.addEncoder(d.charTypes[i].typeId(), EntropyEncoder(d.charTypes[i].alphabet(), 1, w, 1));
    }

    double minCost = static_cast<double>(std::numeric_limits<int>::max());

    QElapsedTimer timer;
    timer.start();

    QVector<QePathState> stack;
    stack.append(QePathState{0, {}});
    while (!stack.isEmpty()) {
        if (timer.elapsed() > 500) {
            break;
        }

        QePathState s = stack.takeLast();
        if (s.position >= n) {
            const double cost = computePathCost(s.path, password, patternEncoder, dataEncoder);
            if (cost < minCost) {
                minCost = cost;
            }
        } else {
            const PatternList& subs = patterns[s.position];
            for (int i = subs.size() - 1; i >= 0; --i) {
                const QePatternInstance* pi = &subs[i];
                QePathState next{s.position + pi->length, s.path};
                next.path.append(pi);
                stack.append(next);
            }
        }
    }

    return static_cast<quint32>(std::ceil(minCost));
}
