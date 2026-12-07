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

#ifndef KEEPASSXC_PWCHARSET_H
#define KEEPASSXC_PWCHARSET_H

#include <QBitArray>
#include <QString>
#include <QVector>

/**
 * An ordered set of characters, as used by the KeePass 2.x password generator.
 *
 * Each character is held once. The order is the order of insertion. The
 * character NUL is never added.
 */
class PwCharSet
{
public:
    static const QString UpperCase;
    static const QString LowerCase;
    static const QString Digits;
    static const QString UpperConsonants;
    static const QString LowerConsonants;
    static const QString UpperVowels;
    static const QString LowerVowels;
    static const QString Punctuation;
    static const QString Brackets;
    static const QString Special;
    static const QString PrintableAsciiSpecial;
    static const QString UpperHex;
    static const QString LowerHex;
    static const QString LookAlike;
    // Latin-1 Supplement except U+00A0 (no-break space) and U+00AD (soft hyphen)
    static const QString Latin1S;

    PwCharSet();
    explicit PwCharSet(const QString& chars);

    int size() const;
    QChar at(int index) const;

    void clear();
    bool contains(QChar ch) const;
    bool containsAll(const QString& chars) const;

    void add(QChar ch);
    void add(const QString& chars);
    void addRange(QChar first, QChar last);
    // Add the characters of a pattern placeholder (for example 'd' for digits).
    // Returns false when the identifier is unknown.
    bool addCharSet(QChar identifier);

    bool remove(QChar ch);
    bool remove(const QString& chars);
    // Remove the characters only when all of them are in the set.
    bool removeIfAllExist(const QString& chars);

    QString toString() const;

    // The KeePass 2.x storage form: a 10 character string for the standard groups
    // ("ULDSPmusBH", '_' when a group is not in the set). The groups are removed
    // from this set; what is left is the additional characters.
    QString packAndRemoveCharRanges();
    void unpackCharRanges(const QString& ranges);

    bool operator==(const PwCharSet& other) const;
    bool operator!=(const PwCharSet& other) const;

private:
    QVector<QChar> m_chars;
    QBitArray m_table;
};

#endif // KEEPASSXC_PWCHARSET_H
