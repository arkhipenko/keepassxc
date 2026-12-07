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

#ifndef KEEPASSXC_ENTROPYDIALOG_H
#define KEEPASSXC_ENTROPYDIALOG_H

#include <QDialog>
#include <QElapsedTimer>
#include <QScopedPointer>

class CryptoHash;
class PwProfile;
class QLabel;
class QLineEdit;
class QProgressBar;

/**
 * Collects random input from the user (mouse movement and typed keys) as
 * additional entropy for the password generator, as KeePass 2.x does.
 */
class EntropyDialog : public QDialog
{
    Q_OBJECT

public:
    explicit EntropyDialog(QWidget* parent = nullptr);
    ~EntropyDialog() override;

    // The collected entropy (a SHA-256 hash); empty until the dialog is accepted
    QByteArray entropy() const;

    // Show the dialog when the profile asks for user entropy. Returns the entropy,
    // or an empty array when the profile does not ask for it or the user cancels.
    static QByteArray collectEntropyIfEnabled(const PwProfile& profile, QWidget* parent);

    // Number of bits collected from the mouse so far
    int collectedBits() const;

public slots:
    void accept() override;

protected:
    bool eventFilter(QObject* watched, QEvent* event) override;

private:
    void addMouseInput(const QPoint& pos);
    void updateUiState();

    QScopedPointer<CryptoHash> m_hash;
    QElapsedTimer m_timer;
    double m_bits = 0.0;
    QByteArray m_entropy;

    QLabel* m_randomArea;
    QProgressBar* m_progress;
    QLineEdit* m_keysEdit;
};

#endif // KEEPASSXC_ENTROPYDIALOG_H
