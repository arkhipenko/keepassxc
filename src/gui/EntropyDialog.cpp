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

#include "EntropyDialog.h"

#include <QDateTime>
#include <QDialogButtonBox>
#include <QGroupBox>
#include <QImage>
#include <QLabel>
#include <QLineEdit>
#include <QMouseEvent>
#include <QPixmap>
#include <QProgressBar>
#include <QVBoxLayout>
#include <QtEndian>

#include "core/pwgen/PwProfile.h"
#include "crypto/CryptoHash.h"
#include "crypto/Random.h"

namespace
{
    constexpr int AreaWidth = 400;
    constexpr int AreaHeight = 160;
    constexpr int MaxBits = 256; // Size of the SHA-256 hash

    QPixmap randomPixmap(int w, int h)
    {
        const QByteArray random = randomGen()->randomArray(w * h);
        QImage image(w, h, QImage::Format_Grayscale8);
        for (int y = 0; y < h; ++y) {
            uchar* line = image.scanLine(y);
            for (int x = 0; x < w; ++x) {
                line[x] = static_cast<uchar>(random[y * w + x]);
            }
        }
        return QPixmap::fromImage(image);
    }
} // namespace

EntropyDialog::EntropyDialog(QWidget* parent)
    : QDialog(parent)
    , m_hash(new CryptoHash(CryptoHash::Sha256))
{
    setWindowTitle(tr("Entropy Collection"));

    auto layout = new QVBoxLayout(this);

    auto intro = new QLabel(tr("Generate additional random bits."), this);
    QFont introFont = intro->font();
    introFont.setBold(true);
    intro->setFont(introFont);
    layout->addWidget(intro);

    auto mouseGroup = new QGroupBox(tr("Random mouse input"), this);
    auto mouseLayout = new QVBoxLayout(mouseGroup);
    mouseLayout->addWidget(new QLabel(tr("Move the mouse randomly in the following field to generate random bits:"), this));

    m_randomArea = new QLabel(mouseGroup);
    m_randomArea->setObjectName("randomArea");
    m_randomArea->setFixedSize(AreaWidth, AreaHeight);
    m_randomArea->setPixmap(randomPixmap(AreaWidth, AreaHeight));
    m_randomArea->setMouseTracking(true);
    m_randomArea->installEventFilter(this);
    mouseLayout->addWidget(m_randomArea, 0, Qt::AlignHCenter);

    auto bitsLayout = new QHBoxLayout();
    bitsLayout->addWidget(new QLabel(tr("Generated bits:"), this));
    m_progress = new QProgressBar(mouseGroup);
    m_progress->setObjectName("bitsProgressBar");
    m_progress->setRange(0, MaxBits);
    m_progress->setTextVisible(true);
    bitsLayout->addWidget(m_progress);
    mouseLayout->addLayout(bitsLayout);
    layout->addWidget(mouseGroup);

    auto keyGroup = new QGroupBox(tr("Random keyboard input"), this);
    auto keyLayout = new QVBoxLayout(keyGroup);
    auto keysLabel = new QLabel(tr("&Type random characters into the following field:"), keyGroup);
    m_keysEdit = new QLineEdit(keyGroup);
    m_keysEdit->setObjectName("keysEdit");
    keysLabel->setBuddy(m_keysEdit);
    keyLayout->addWidget(keysLabel);
    keyLayout->addWidget(m_keysEdit);
    auto keysDesc = new QLabel(tr("Just hack some random keys into the box above. You do not need to remember them. "
                                  "They are only used as a random seed for a cryptographically strong random number generator."),
                               keyGroup);
    keysDesc->setWordWrap(true);
    keyLayout->addWidget(keysDesc);
    layout->addWidget(keyGroup);

    auto buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, this);
    connect(buttons, &QDialogButtonBox::accepted, this, &EntropyDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, this, &EntropyDialog::reject);
    layout->addWidget(buttons);

    // Start the hash with a random value
    m_hash->addData(randomGen()->randomArray(16));
    m_timer.start();

    updateUiState();
    m_keysEdit->setFocus();
}

EntropyDialog::~EntropyDialog()
{
    m_entropy.fill('\0');
}

QByteArray EntropyDialog::entropy() const
{
    return m_entropy;
}

int EntropyDialog::collectedBits() const
{
    return qMin(static_cast<int>(m_bits), MaxBits);
}

QByteArray EntropyDialog::collectEntropyIfEnabled(const PwProfile& profile, QWidget* parent)
{
    if (!profile.collectUserEntropy) {
        return {};
    }
    EntropyDialog dialog(parent);
    if (dialog.exec() != QDialog::Accepted) {
        return {};
    }
    return dialog.entropy();
}

bool EntropyDialog::eventFilter(QObject* watched, QEvent* event)
{
    if (watched == m_randomArea && event->type() == QEvent::MouseMove) {
        auto* mouseEvent = static_cast<QMouseEvent*>(event);
        addMouseInput(mouseEvent->position().toPoint());
    }
    return QDialog::eventFilter(watched, event);
}

void EntropyDialog::addMouseInput(const QPoint& pos)
{
    if (!m_hash) {
        return;
    }

    QByteArray data(8 + 8 + 4 + 4, '\0');
    qToLittleEndian<qint64>(QDateTime::currentMSecsSinceEpoch(), data.data());
    qToLittleEndian<qint64>(m_timer.nsecsElapsed(), data.data() + 8);
    qToLittleEndian<qint32>(pos.x(), data.data() + 16);
    qToLittleEndian<qint32>(pos.y(), data.data() + 20);
    m_hash->addData(data);

    m_bits += 0.125;
    updateUiState();
}

void EntropyDialog::updateUiState()
{
    const int bits = collectedBits();
    m_progress->setValue(bits);
    m_progress->setFormat(tr("%1 bits").arg(bits));
}

void EntropyDialog::accept()
{
    if (m_hash) {
        const QString text = m_keysEdit->text();
        if (!text.isEmpty()) {
            QByteArray textBytes = text.toUtf8();
            m_hash->addData(textBytes);
            textBytes.fill('\0');
        }
        m_entropy = m_hash->result();
        m_hash.reset();

        // Also add the bits to the system random source
        auto rng = randomGen()->getRng();
        if (rng) {
            try {
                rng->add_entropy(reinterpret_cast<const uint8_t*>(m_entropy.constData()),
                                 static_cast<size_t>(m_entropy.size()));
            } catch (std::exception& e) {
                // Not fatal: the entropy is still mixed into the generated password
                qWarning("EntropyDialog: could not add entropy to the random source: %s", e.what());
            }
        }
    }
    QDialog::accept();
}
