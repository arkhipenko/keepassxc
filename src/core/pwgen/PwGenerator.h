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

#ifndef KEEPASSXC_PWGENERATOR_H
#define KEEPASSXC_PWGENERATOR_H

#include <QByteArray>
#include <QString>

#include <functional>

#include "core/pwgen/PwProfile.h"

class Entry;

/**
 * The KeePass 2.x password generator: character set and pattern based
 * generation, with the KeePass rules and options.
 */
class PwGenerator
{
public:
    enum class Error
    {
        Success = 0,
        Unknown = 1,
        TooFewCharacters = 2,
        UnknownAlgorithm = 3,
        InvalidCharSet = 4,
        InvalidPattern = 5
    };

    // Generate one password. The user entropy, when not empty, is mixed into the
    // random source. On an error the password is empty.
    static Error generate(QString& password, const PwProfile& profile, const QByteArray& userEntropy = {});

    static QString errorToString(Error error, bool withHeader);

    /**
     * Generate a password that does not change when its placeholders are
     * resolved. A character set password that changes is generated again without a
     * question. For other passwords, askAccept is called (when not set, the password
     * is accepted); it returns true to accept the password, false to generate a new one.
     * After an accepted password *acceptAlways is true, and while it is true no password
     * is checked (this keeps the answer for a series of passwords).
     * The context entry, when given, is used to resolve the placeholders.
     * On an error the result is empty and errorText is set.
     */
    using AcceptCallback = std::function<bool(const QString& password)>;
    static QString generateAcceptable(const PwProfile& profile,
                                      const QByteArray& userEntropy,
                                      const Entry* context,
                                      QString* errorText = nullptr,
                                      const AcceptCallback& askAccept = {},
                                      bool* acceptAlways = nullptr);

    // True when resolving the placeholders in the password changes it
    static bool hasPlaceholderVariant(const QString& password, const Entry* context);
};

#endif // KEEPASSXC_PWGENERATOR_H
