/*
 *  Copyright (C) 2019 KeePassXC Team <team@keepassxc.org>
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

#ifndef KEEPASSXC_GENERATE_H
#define KEEPASSXC_GENERATE_H

#include "Command.h"

#include "core/pwgen/PwProfile.h"

class Generate : public Command
{
public:
    /**
     * The password generator settings of the command line: a KeePass 2.x
     * generator profile, and the character groups of which the password must
     * contain at least one character (option --every-group).
     */
    class Generator
    {
    public:
        PwProfile profile;
        QStringList requiredGroups;

        // Generate a password. A character set password that contains a placeholder
        // is generated again, as in KeePass 2.x. On an error the result is empty and
        // errorText is set.
        QString generatePassword(QString* errorText = nullptr) const;
    };

    Generate();
    int execute(const QStringList& arguments) override;

    // Make the generator from the options. On an error, write the error to STDERR
    // and return a null pointer.
    static QSharedPointer<Generator> createGenerator(QSharedPointer<QCommandLineParser> parser);

    static const QCommandLineOption PasswordLengthOption;
    static const QCommandLineOption LowerCaseOption;
    static const QCommandLineOption UpperCaseOption;
    static const QCommandLineOption NumbersOption;
    static const QCommandLineOption SpecialCharsOption;
    static const QCommandLineOption ExtendedAsciiOption;
    static const QCommandLineOption ExcludeCharsOption;
    static const QCommandLineOption ExcludeSimilarCharsOption;
    static const QCommandLineOption IncludeEveryGroupOption;
    static const QCommandLineOption CustomCharacterSetOption;
    static const QCommandLineOption ProfileOption;
    static const QCommandLineOption PatternOption;
    static const QCommandLineOption PermuteOption;
    static const QCommandLineOption NoRepeatOption;
    static const QCommandLineOption ListProfilesOption;

    static const int DefaultLength;

    // The generation options, for the commands that can generate a password
    static QList<QCommandLineOption> generatorOptions();
};

#endif // KEEPASSXC_GENERATE_H
