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

#ifndef KEEPASSXC_TESTPWGENERATOR_H
#define KEEPASSXC_TESTPWGENERATOR_H

#include <QObject>
#include <QTemporaryDir>

class TestPwGenerator : public QObject
{
    Q_OBJECT

private slots:
    void initTestCase();

    void testCharSet();
    void testCharSetPacking();
    void testCharSetGeneration();
    void testCharSetErrors();
    void testNoRepeat();
    void testExclusions();
    void testPattern_data();
    void testPattern();
    void testPatternErrors_data();
    void testPatternErrors();
    void testPatternPermute();
    void testUserEntropy();
    void testPlaceholders();
    void testDeriveFromPassword();
    void testBuiltInProfiles();
    void testProfileStorage();
    void testKeePassConfigImport();
    void testQualityEstimation_data();
    void testQualityEstimation();

private:
    QTemporaryDir m_tempDir;
};

#endif // KEEPASSXC_TESTPWGENERATOR_H
