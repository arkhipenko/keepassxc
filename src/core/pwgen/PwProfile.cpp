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

#include "PwProfile.h"

#include <QXmlStreamReader>

namespace
{
    // KeePass writes booleans as "true" and "false"
    bool parseBool(const QString& value)
    {
        return value.trimmed().compare(QLatin1String("true"), Qt::CaseInsensitive) == 0;
    }
} // namespace

PwProfile::PwProfile()
    : charSet(PwCharSet::UpperCase + PwCharSet::LowerCase + PwCharSet::Digits)
{
}

QString PwProfile::charSetRanges() const
{
    PwCharSet copy(charSet.toString());
    return copy.packAndRemoveCharRanges();
}

QString PwProfile::charSetAdditional() const
{
    PwCharSet copy(charSet.toString());
    copy.packAndRemoveCharRanges();
    return copy.toString();
}

void PwProfile::setCharSet(const QString& ranges, const QString& additional)
{
    PwCharSet pcs(additional);
    pcs.unpackCharRanges(ranges);
    charSet = pcs;
}

bool PwProfile::hasSecurityReducingOption() const
{
    return excludeLookAlike || noRepeatingCharacters || !excludeCharacters.isEmpty();
}

bool PwProfile::operator==(const PwProfile& other) const
{
    return name == other.name && generatorType == other.generatorType
           && collectUserEntropy == other.collectUserEntropy && length == other.length && charSet == other.charSet
           && pattern == other.pattern && patternPermutePassword == other.patternPermutePassword
           && excludeLookAlike == other.excludeLookAlike && noRepeatingCharacters == other.noRepeatingCharacters
           && excludeCharacters == other.excludeCharacters && customAlgorithmUuid == other.customAlgorithmUuid
           && customAlgorithmOptions == other.customAlgorithmOptions;
}

bool PwProfile::operator!=(const PwProfile& other) const
{
    return !(*this == other);
}

QString PwProfile::generatorTypeToString(GeneratorType type)
{
    switch (type) {
    case GeneratorType::Pattern:
        return QStringLiteral("Pattern");
    case GeneratorType::Custom:
        return QStringLiteral("Custom");
    case GeneratorType::CharSet:
    default:
        return QStringLiteral("CharSet");
    }
}

PwProfile::GeneratorType PwProfile::generatorTypeFromString(const QString& type, bool* ok)
{
    if (ok) {
        *ok = true;
    }
    const QString t = type.trimmed();
    if (t == QLatin1String("CharSet")) {
        return GeneratorType::CharSet;
    }
    if (t == QLatin1String("Pattern")) {
        return GeneratorType::Pattern;
    }
    if (t == QLatin1String("Custom")) {
        return GeneratorType::Custom;
    }
    if (ok) {
        *ok = false;
    }
    return GeneratorType::CharSet;
}

QJsonObject PwProfile::toJson() const
{
    QJsonObject json;
    json["Name"] = name;
    json["GeneratorType"] = generatorTypeToString(generatorType);
    json["CollectUserEntropy"] = collectUserEntropy;
    json["Length"] = length;
    json["CharSetRanges"] = charSetRanges();
    json["CharSetAdditional"] = charSetAdditional();
    json["Pattern"] = pattern;
    json["PatternPermutePassword"] = patternPermutePassword;
    json["ExcludeLookAlike"] = excludeLookAlike;
    json["NoRepeatingCharacters"] = noRepeatingCharacters;
    json["ExcludeCharacters"] = excludeCharacters;
    if (!customAlgorithmUuid.isEmpty()) {
        json["CustomAlgorithmUuid"] = customAlgorithmUuid;
    }
    if (!customAlgorithmOptions.isEmpty()) {
        json["CustomAlgorithmOptions"] = customAlgorithmOptions;
    }
    return json;
}

PwProfile PwProfile::fromJson(const QJsonObject& json)
{
    PwProfile p;
    p.name = json.value("Name").toString();
    p.generatorType = generatorTypeFromString(json.value("GeneratorType").toString());
    p.collectUserEntropy = json.value("CollectUserEntropy").toBool(false);
    p.length = qMax(0, json.value("Length").toInt(20));
    if (json.contains("CharSetRanges") || json.contains("CharSetAdditional")) {
        p.setCharSet(json.value("CharSetRanges").toString(), json.value("CharSetAdditional").toString());
    }
    p.pattern = json.value("Pattern").toString();
    p.patternPermutePassword = json.value("PatternPermutePassword").toBool(false);
    p.excludeLookAlike = json.value("ExcludeLookAlike").toBool(false);
    p.noRepeatingCharacters = json.value("NoRepeatingCharacters").toBool(false);
    p.excludeCharacters = json.value("ExcludeCharacters").toString();
    p.customAlgorithmUuid = json.value("CustomAlgorithmUuid").toString();
    p.customAlgorithmOptions = json.value("CustomAlgorithmOptions").toString();
    return p;
}

PwProfile PwProfile::fromKeePassXml(QXmlStreamReader& xml)
{
    Q_ASSERT(xml.isStartElement());

    PwProfile p;
    // KeePass leaves out elements that have their default value. The character set
    // stays at its default unless one of its two elements is present.
    bool hasRanges = false;
    bool hasAdditional = false;
    QString ranges;
    QString additional;

    while (xml.readNextStartElement()) {
        const auto tag = xml.name();
        if (tag == QLatin1String("Name")) {
            p.name = xml.readElementText();
        } else if (tag == QLatin1String("GeneratorType")) {
            p.generatorType = generatorTypeFromString(xml.readElementText());
        } else if (tag == QLatin1String("CollectUserEntropy")) {
            p.collectUserEntropy = parseBool(xml.readElementText());
        } else if (tag == QLatin1String("Length")) {
            p.length = qMax(0, xml.readElementText().trimmed().toInt());
        } else if (tag == QLatin1String("CharSetRanges")) {
            ranges = xml.readElementText();
            hasRanges = true;
        } else if (tag == QLatin1String("CharSetAdditional")) {
            additional = xml.readElementText();
            hasAdditional = true;
        } else if (tag == QLatin1String("Pattern")) {
            p.pattern = xml.readElementText();
        } else if (tag == QLatin1String("PatternPermutePassword")) {
            p.patternPermutePassword = parseBool(xml.readElementText());
        } else if (tag == QLatin1String("ExcludeLookAlike")) {
            p.excludeLookAlike = parseBool(xml.readElementText());
        } else if (tag == QLatin1String("NoRepeatingCharacters")) {
            p.noRepeatingCharacters = parseBool(xml.readElementText());
        } else if (tag == QLatin1String("ExcludeCharacters")) {
            p.excludeCharacters = xml.readElementText();
        } else if (tag == QLatin1String("CustomAlgorithmUuid")) {
            p.customAlgorithmUuid = xml.readElementText();
        } else if (tag == QLatin1String("CustomAlgorithmOptions")) {
            p.customAlgorithmOptions = xml.readElementText();
        } else {
            xml.skipCurrentElement();
        }
    }

    if (hasRanges || hasAdditional) {
        p.setCharSet(ranges, additional);
    }
    return p;
}

PwProfile PwProfile::deriveFromPassword(const QString& password)
{
    PwProfile p;
    p.generatorType = GeneratorType::CharSet;
    p.length = password.size();

    PwCharSet& pcs = p.charSet;
    pcs.clear();
    for (const QChar ch : password) {
        const ushort c = ch.unicode();
        if (c >= 'A' && c <= 'Z') {
            pcs.add(PwCharSet::UpperCase);
        } else if (c >= 'a' && c <= 'z') {
            pcs.add(PwCharSet::LowerCase);
        } else if (c >= '0' && c <= '9') {
            pcs.add(PwCharSet::Digits);
        } else if (PwCharSet::Special.contains(ch)) {
            pcs.add(PwCharSet::Special);
        } else if (c == ' ') {
            pcs.add(ch);
        } else if (c == '-') {
            pcs.add(ch);
        } else if (c == '_') {
            pcs.add(ch);
        } else if (PwCharSet::Brackets.contains(ch)) {
            pcs.add(PwCharSet::Brackets);
        } else if (PwCharSet::Latin1S.contains(ch)) {
            pcs.add(PwCharSet::Latin1S);
        } else {
            pcs.add(ch);
        }
    }
    return p;
}
