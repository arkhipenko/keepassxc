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

#ifndef KEEPASSXC_QUALITYESTIMATION_H
#define KEEPASSXC_QUALITYESTIMATION_H

#include <QString>

/**
 * The password quality estimation of KeePass 2.x.
 *
 * The password is split into patterns (character classes, repetitions, numbers,
 * sequences of equal difference, popular passwords, also with "leet" letters).
 * The cheapest coding of the password, in bits, is the estimated quality.
 */
class QualityEstimation
{
public:
    // Estimated strength of the password in bits
    static quint32 estimatePasswordBits(const QString& password);

    // True when the lower-case word is in the list of popular passwords
    static bool isPopularPassword(const QString& lowerCaseWord);
};

#endif // KEEPASSXC_QUALITYESTIMATION_H
