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

#include "PwCharSet.h"

namespace
{
    QString makeLatin1S()
    {
        QString s;
        for (int c = 0xA1; c <= 0xFF; ++c) {
            if (c != 0xAD) {
                s.append(QChar(c));
            }
        }
        return s;
    }
} // namespace

const QString PwCharSet::UpperCase = QStringLiteral("ABCDEFGHIJKLMNOPQRSTUVWXYZ");
const QString PwCharSet::LowerCase = QStringLiteral("abcdefghijklmnopqrstuvwxyz");
const QString PwCharSet::Digits = QStringLiteral("0123456789");
const QString PwCharSet::UpperConsonants = QStringLiteral("BCDFGHJKLMNPQRSTVWXYZ");
const QString PwCharSet::LowerConsonants = QStringLiteral("bcdfghjklmnpqrstvwxyz");
const QString PwCharSet::UpperVowels = QStringLiteral("AEIOU");
const QString PwCharSet::LowerVowels = QStringLiteral("aeiou");
const QString PwCharSet::Punctuation = QStringLiteral(",.;:");
const QString PwCharSet::Brackets = QStringLiteral("[]{}()<>");
const QString PwCharSet::Special = QStringLiteral("!\"#$%&'*+,./:;=?@\\^`|~");
const QString PwCharSet::PrintableAsciiSpecial = QStringLiteral("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~");
const QString PwCharSet::UpperHex = QStringLiteral("0123456789ABCDEF");
const QString PwCharSet::LowerHex = QStringLiteral("0123456789abcdef");
const QString PwCharSet::LookAlike = QStringLiteral("O0Il1|");
const QString PwCharSet::Latin1S = makeLatin1S();

PwCharSet::PwCharSet()
    : m_table(0x10000)
{
}

PwCharSet::PwCharSet(const QString& chars)
    : m_table(0x10000)
{
    add(chars);
}

int PwCharSet::size() const
{
    return m_chars.size();
}

QChar PwCharSet::at(int index) const
{
    Q_ASSERT(index >= 0 && index < m_chars.size());
    return m_chars.at(index);
}

void PwCharSet::clear()
{
    m_chars.clear();
    m_table.fill(false);
}

bool PwCharSet::contains(QChar ch) const
{
    return m_table.testBit(ch.unicode());
}

bool PwCharSet::containsAll(const QString& chars) const
{
    for (const QChar ch : chars) {
        if (!contains(ch)) {
            return false;
        }
    }
    return true;
}

void PwCharSet::add(QChar ch)
{
    if (ch.unicode() == 0) {
        return;
    }
    if (!contains(ch)) {
        m_chars.append(ch);
        m_table.setBit(ch.unicode());
    }
}

void PwCharSet::add(const QString& chars)
{
    for (const QChar ch : chars) {
        add(ch);
    }
}

void PwCharSet::addRange(QChar first, QChar last)
{
    for (int c = first.unicode(); c <= last.unicode(); ++c) {
        add(QChar(c));
    }
}

bool PwCharSet::addCharSet(QChar identifier)
{
    switch (identifier.unicode()) {
    case 'a':
        add(LowerCase);
        add(Digits);
        break;
    case 'A':
        add(LowerCase);
        add(UpperCase);
        add(Digits);
        break;
    case 'U':
        add(UpperCase);
        add(Digits);
        break;
    case 'c':
        add(LowerConsonants);
        break;
    case 'C':
        add(LowerConsonants);
        add(UpperConsonants);
        break;
    case 'z':
        add(UpperConsonants);
        break;
    case 'd':
        add(Digits);
        break;
    case 'h':
        add(LowerHex);
        break;
    case 'H':
        add(UpperHex);
        break;
    case 'l':
        add(LowerCase);
        break;
    case 'L':
        add(LowerCase);
        add(UpperCase);
        break;
    case 'u':
        add(UpperCase);
        break;
    case 'p':
        add(Punctuation);
        break;
    case 'b':
        add(Brackets);
        break;
    case 's':
        add(PrintableAsciiSpecial);
        break;
    case 'S':
        add(UpperCase);
        add(LowerCase);
        add(Digits);
        add(PrintableAsciiSpecial);
        break;
    case 'v':
        add(LowerVowels);
        break;
    case 'V':
        add(LowerVowels);
        add(UpperVowels);
        break;
    case 'Z':
        add(UpperVowels);
        break;
    case 'x':
        add(Latin1S);
        break;
    default:
        return false;
    }
    return true;
}

bool PwCharSet::remove(QChar ch)
{
    m_table.clearBit(ch.unicode());
    return m_chars.removeOne(ch);
}

bool PwCharSet::remove(const QString& chars)
{
    bool result = true;
    for (const QChar ch : chars) {
        if (!remove(ch)) {
            result = false;
        }
    }
    return result;
}

bool PwCharSet::removeIfAllExist(const QString& chars)
{
    if (!containsAll(chars)) {
        return false;
    }
    return remove(chars);
}

QString PwCharSet::toString() const
{
    QString s;
    s.reserve(m_chars.size());
    for (const QChar ch : m_chars) {
        s.append(ch);
    }
    return s;
}

QString PwCharSet::packAndRemoveCharRanges()
{
    QString s;
    s.append(removeIfAllExist(UpperCase) ? 'U' : '_');
    s.append(removeIfAllExist(LowerCase) ? 'L' : '_');
    s.append(removeIfAllExist(Digits) ? 'D' : '_');
    s.append(removeIfAllExist(Special) ? 'S' : '_');
    s.append(removeIfAllExist(Punctuation) ? 'P' : '_');
    s.append(removeIfAllExist(QStringLiteral("-")) ? 'm' : '_');
    s.append(removeIfAllExist(QStringLiteral("_")) ? 'u' : '_');
    s.append(removeIfAllExist(QStringLiteral(" ")) ? 's' : '_');
    s.append(removeIfAllExist(Brackets) ? 'B' : '_');
    s.append(removeIfAllExist(Latin1S) ? 'H' : '_');
    return s;
}

void PwCharSet::unpackCharRanges(const QString& ranges)
{
    if (ranges.size() < 10) {
        return;
    }
    if (ranges[0] != '_') {
        add(UpperCase);
    }
    if (ranges[1] != '_') {
        add(LowerCase);
    }
    if (ranges[2] != '_') {
        add(Digits);
    }
    if (ranges[3] != '_') {
        add(Special);
    }
    if (ranges[4] != '_') {
        add(Punctuation);
    }
    if (ranges[5] != '_') {
        add(QChar('-'));
    }
    if (ranges[6] != '_') {
        add(QChar('_'));
    }
    if (ranges[7] != '_') {
        add(QChar(' '));
    }
    if (ranges[8] != '_') {
        add(Brackets);
    }
    if (ranges[9] != '_') {
        add(Latin1S);
    }
}

bool PwCharSet::operator==(const PwCharSet& other) const
{
    return m_chars.size() == other.m_chars.size() && m_table == other.m_table;
}

bool PwCharSet::operator!=(const PwCharSet& other) const
{
    return !(*this == other);
}
