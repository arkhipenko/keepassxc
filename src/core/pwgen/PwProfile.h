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

#ifndef KEEPASSXC_PWPROFILE_H
#define KEEPASSXC_PWPROFILE_H

#include <QJsonObject>
#include <QList>

#include "core/pwgen/PwCharSet.h"

class QXmlStreamReader;

/**
 * The settings of one password generation, as a KeePass 2.x password
 * generator profile.
 */
class PwProfile
{
public:
    enum class GeneratorType
    {
        CharSet = 0,
        Pattern = 1,
        // Plugin algorithm of KeePass 2.x. This application has none; a profile of
        // this type cannot generate passwords.
        Custom = 2
    };

    PwProfile();

    QString name;
    GeneratorType generatorType = GeneratorType::CharSet;
    bool collectUserEntropy = false;
    int length = 20;
    PwCharSet charSet;
    QString pattern;
    bool patternPermutePassword = false;
    bool excludeLookAlike = false;
    bool noRepeatingCharacters = false;
    QString excludeCharacters;
    // Kept only so that a profile from KeePass 2.x is not changed when it is saved again
    QString customAlgorithmUuid;
    QString customAlgorithmOptions;

    // The KeePass 2.x storage form of the character set
    QString charSetRanges() const;
    QString charSetAdditional() const;
    void setCharSet(const QString& ranges, const QString& additional);

    // True when an option reduces the security of the generated passwords
    bool hasSecurityReducingOption() const;

    bool operator==(const PwProfile& other) const;
    bool operator!=(const PwProfile& other) const;

    QJsonObject toJson() const;
    static PwProfile fromJson(const QJsonObject& json);

    // Read one profile element of a KeePass 2.x configuration file. The reader
    // must be on the start element; it is left on the matching end element.
    static PwProfile fromKeePassXml(QXmlStreamReader& xml);

    // A character set profile that matches the character groups of a password
    static PwProfile deriveFromPassword(const QString& password);

    static QString generatorTypeToString(GeneratorType type);
    static GeneratorType generatorTypeFromString(const QString& type, bool* ok = nullptr);
};

#endif // KEEPASSXC_PWPROFILE_H
