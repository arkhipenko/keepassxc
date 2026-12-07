/*
 *  Copyright (C) 2013 Felix Geyer <debfx@fobos.de>
 *  Copyright (C) 2017 KeePassXC Team <team@keepassxc.org>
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

#include "PasswordGeneratorWidget.h"
#include "ui_PasswordGeneratorWidget.h"

#include <QCloseEvent>
#include <QDir>
#include <QFontDatabase>
#include <QInputDialog>
#include <QRegularExpression>
#include <QShortcut>
#include <QTimer>

#include "core/Config.h"
#include "core/PasswordHealth.h"
#include "core/Resources.h"
#include "core/pwgen/PwGenerator.h"
#include "core/pwgen/PwProfiles.h"
#include "core/pwgen/QualityEstimation.h"
#include "gui/Clipboard.h"
#include "gui/EntropyDialog.h"
#include "gui/FileDialog.h"
#include "gui/Icons.h"
#include "gui/MessageBox.h"
#include "gui/styles/StateColorPalette.h"

namespace
{
    // Values of the KeePass 2.x preview
    constexpr int MaxPreviewPasswords = 50;
    constexpr int PreviewDurationMs = 1500;
    constexpr int PreviewSliceMs = 40;

    // Block the update of the controls while the options are changed by code
    class UpdateBlocker
    {
    public:
        explicit UpdateBlocker(int& counter)
            : m_counter(counter)
        {
            ++m_counter;
        }
        ~UpdateBlocker()
        {
            --m_counter;
        }

    private:
        int& m_counter;
    };
} // namespace

PasswordGeneratorWidget::PasswordGeneratorWidget(QWidget* parent)
    : QWidget(parent)
    , m_dicewareGenerator(new PassphraseGenerator())
    , m_ui(new Ui::PasswordGeneratorWidget())
{
    m_ui->setupUi(this);

    m_ui->buttonGenerate->setIcon(icons()->icon("refresh"));
    m_ui->buttonGenerate->setToolTip(
        tr("Regenerate password (%1)").arg(m_ui->buttonGenerate->shortcut().toString(QKeySequence::NativeText)));
    m_ui->buttonCopy->setIcon(icons()->icon("clipboard-text"));
    m_ui->buttonDeleteWordList->setIcon(icons()->icon("trash"));
    m_ui->buttonAddWordList->setIcon(icons()->icon("document-new"));
    m_ui->buttonProfileSave->setIcon(icons()->icon("document-save-as"));
    m_ui->buttonProfileDelete->setIcon(icons()->icon("trash"));
    m_ui->buttonProfileImport->setIcon(icons()->icon("document-import"));
    m_ui->buttonClose->setShortcut(Qt::Key_Escape);

    QFont boldFont = m_ui->radioCharSet->font();
    boldFont.setBold(true);
    m_ui->radioCharSet->setFont(boldFont);
    m_ui->radioPattern->setFont(boldFont);
    m_ui->textPreview->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    m_advancedTabText = m_ui->optionsTabWidget->tabText(m_ui->optionsTabWidget->indexOf(m_ui->advancedTab));

    // Character set tool tips, as KeePass shows them
    m_ui->checkUpperCase->setToolTip(PwCharSet::UpperCase);
    m_ui->checkLowerCase->setToolTip(PwCharSet::LowerCase);
    m_ui->checkDigits->setToolTip(PwCharSet::Digits);
    m_ui->checkSpecial->setToolTip(PwCharSet::Special);
    m_ui->checkLatin1S->setToolTip(PwCharSet::Latin1S.left(47) + "\n" + PwCharSet::Latin1S.mid(47));

    // Add two shortcuts to save the form CTRL+Enter and CTRL+S
    auto shortcut = new QShortcut(Qt::CTRL | Qt::Key_Return, this);
    connect(shortcut, &QShortcut::activated, this, [this] { applyPassword(); });
    shortcut = new QShortcut(Qt::CTRL | Qt::Key_S, this);
    connect(shortcut, &QShortcut::activated, this, [this] { applyPassword(); });

    connect(m_ui->editNewPassword, SIGNAL(textChanged(QString)), SLOT(updateButtonsEnabled(QString)));
    connect(m_ui->editNewPassword, SIGNAL(textChanged(QString)), SLOT(updatePasswordStrength()));
    connect(m_ui->editNewPassword, SIGNAL(textChanged(QString)), SLOT(updatePasswordLengthLabel(QString)));
    connect(m_ui->buttonApply, SIGNAL(clicked()), SLOT(applyPassword()));
    connect(m_ui->buttonCopy, SIGNAL(clicked()), SLOT(copyPassword()));
    connect(m_ui->buttonGenerate, SIGNAL(clicked()), SLOT(generateClicked()));
    connect(m_ui->buttonDeleteWordList, SIGNAL(clicked()), SLOT(removeCustomWordList()));
    connect(m_ui->buttonAddWordList, SIGNAL(clicked()), SLOT(addWordList()));
    connect(m_ui->buttonClose, SIGNAL(clicked()), SIGNAL(closed()));

    // Password tab: the options of the KeePass 2.x generator
    connect(m_ui->comboProfiles, SIGNAL(currentIndexChanged(int)), SLOT(profileSelected()));
    connect(m_ui->buttonProfileSave, SIGNAL(clicked()), SLOT(saveProfile()));
    connect(m_ui->buttonProfileDelete, SIGNAL(clicked()), SLOT(deleteProfile()));
    connect(m_ui->buttonProfileImport, SIGNAL(clicked()), SLOT(importProfiles()));
    // The two radio buttons exclude each other: one signal is enough
    connect(m_ui->radioPattern, SIGNAL(toggled(bool)), SLOT(optionChanged()));
    for (auto* check : {m_ui->checkUpperCase,
                        m_ui->checkLowerCase,
                        m_ui->checkDigits,
                        m_ui->checkMinus,
                        m_ui->checkUnderline,
                        m_ui->checkSpace,
                        m_ui->checkSpecial,
                        m_ui->checkBrackets,
                        m_ui->checkLatin1S,
                        m_ui->checkPatternPermute,
                        m_ui->checkEntropy,
                        m_ui->checkNoRepeat,
                        m_ui->checkExcludeLookAlike}) {
        connect(check, SIGNAL(toggled(bool)), SLOT(optionChanged()));
    }
    for (auto* edit : {m_ui->editCustomChars, m_ui->editPattern, m_ui->editExcludeChars}) {
        connect(edit, SIGNAL(textChanged(QString)), SLOT(optionChanged()));
    }
    connect(m_ui->spinBoxLength, SIGNAL(valueChanged(int)), SLOT(optionChanged()));
    connect(m_ui->optionsTabWidget, SIGNAL(currentChanged(int)), SLOT(optionsTabChanged()));

    m_previewTimer.setInterval(0);
    connect(&m_previewTimer, SIGNAL(timeout()), SLOT(previewStep()));

    // Passphrase tab
    connect(m_ui->sliderWordCount, SIGNAL(valueChanged(int)), SLOT(passphraseLengthChanged(int)));
    connect(m_ui->spinBoxWordCount, SIGNAL(valueChanged(int)), SLOT(passphraseLengthChanged(int)));

    connect(m_ui->editWordSeparator, SIGNAL(textChanged(QString)), SLOT(updateGenerator()));
    connect(m_ui->comboBoxWordList, SIGNAL(currentIndexChanged(int)), SLOT(updateGenerator()));
    connect(m_ui->tabWidget, SIGNAL(currentChanged(int)), SLOT(updateGenerator()));
    connect(m_ui->wordCaseComboBox, SIGNAL(currentIndexChanged(int)), SLOT(updateGenerator()));

    // set font size of password quality, characters, and entropy labels dynamically to 80% of
    // the default font size, but make it no smaller than 8pt
    QFont defaultFont;
    auto smallerSize = static_cast<int>(defaultFont.pointSize() * 0.8f);
    if (smallerSize >= 8) {
        defaultFont.setPointSize(smallerSize);
        m_ui->entropyLabel->setFont(defaultFont);
        m_ui->strengthLabel->setFont(defaultFont);
        m_ui->passwordLengthLabel->setFont(defaultFont);
    }

    // set default separator to Space
    m_ui->editWordSeparator->setText(PassphraseGenerator::DefaultSeparator);

    // add passphrase generator case options
    m_ui->wordCaseComboBox->addItem(tr("lower case"), PassphraseGenerator::LOWERCASE);
    m_ui->wordCaseComboBox->addItem(tr("UPPER CASE"), PassphraseGenerator::UPPERCASE);
    m_ui->wordCaseComboBox->addItem(tr("Title Case"), PassphraseGenerator::TITLECASE);
    m_ui->wordCaseComboBox->addItem(tr("MIXED case"), PassphraseGenerator::MIXEDCASE);

    // load system-wide wordlists
    QDir path(resources()->wordlistPath(""));
    for (const auto& fileName : path.entryList(QDir::Files)) {
        m_ui->comboBoxWordList->addItem(tr("(SYSTEM)") + " " + fileName, fileName);
    }

    m_firstCustomWordlistIndex = m_ui->comboBoxWordList->count();

    // load user-provided wordlists
    path = QDir(resources()->userWordlistPath(""));
    for (const auto& fileName : path.entryList(QDir::Files)) {
        m_ui->comboBoxWordList->addItem(fileName, path.absolutePath() + QDir::separator() + fileName);
    }

    // Set color of wordlist warning
    StateColorPalette statePalette;
    auto color = statePalette.color(StateColorPalette::ColorRole::False);
    m_ui->labelWordListWarning->setStyleSheet(QString("QLabel { color: %1; }").arg(color.name()));

    loadSettings();
}

PasswordGeneratorWidget::~PasswordGeneratorWidget() = default;

void PasswordGeneratorWidget::closeEvent(QCloseEvent* event)
{
    stopPreview();
    // Emits closed signal when clicking X from title bar
    emit closed();
    QWidget::closeEvent(event);
}

PasswordGeneratorWidget* PasswordGeneratorWidget::popupGenerator(QWidget* parent)
{
    auto pwGenerator = new PasswordGeneratorWidget(parent);
    pwGenerator->setWindowModality(Qt::ApplicationModal);
    pwGenerator->setWindowFlags(Qt::Dialog | Qt::MSWindowsFixedSizeDialogHint);
    pwGenerator->setStandaloneMode(false);

    connect(pwGenerator, SIGNAL(closed()), pwGenerator, SLOT(deleteLater()));

    pwGenerator->show();
    pwGenerator->raise();
    pwGenerator->activateWindow();
    pwGenerator->adjustSize();

    return pwGenerator;
}

bool PasswordGeneratorWidget::askAcceptPlaceholderPassword(QWidget* parent, const QString& password)
{
    const QString text = password + QStringLiteral("\n\n")
                         + tr("The generated password contains a placeholder. When using this password (e.g. by "
                              "copying it to the clipboard or auto-typing it), the placeholder will be replaced, "
                              "i.e. effectively a different password might be used.")
                         + QStringLiteral("\n\n") + tr("Accept this password?");
    return MessageBox::question(
               parent, tr("Password Generator"), text, MessageBox::Yes | MessageBox::No, MessageBox::No)
           == MessageBox::Yes;
}

QString PasswordGeneratorWidget::customMeta() const
{
    return QStringLiteral("(%1)").arg(tr("Custom"));
}

QString PasswordGeneratorWidget::deriveFromPreviousMeta() const
{
    return QStringLiteral("(%1)").arg(tr("Derive from previous password"));
}

QString PasswordGeneratorWidget::autoGeneratedMeta() const
{
    return QStringLiteral("(%1)").arg(tr("Automatically generated passwords for new entries"));
}

void PasswordGeneratorWidget::loadSettings()
{
    // Diceware config
    m_ui->spinBoxWordCount->setValue(config()->get(Config::PasswordGenerator_WordCount).toInt());
    m_ui->editWordSeparator->setText(config()->get(Config::PasswordGenerator_WordSeparator).toString());
    int i = m_ui->comboBoxWordList->findData(config()->get(Config::PasswordGenerator_WordList).toString());
    if (i > -1) {
        m_ui->comboBoxWordList->setCurrentIndex(i);
    }
    m_ui->wordCaseComboBox->setCurrentIndex(config()->get(Config::PasswordGenerator_WordCase).toInt());

    // Password or diceware?
    m_ui->tabWidget->setCurrentIndex(config()->get(Config::PasswordGenerator_Type).toInt());

    // As KeePass 2.x: start with the profile for new entries, or with the
    // profile derived from the previous password
    m_ui->optionsTabWidget->setCurrentWidget(m_ui->settingsTab);
    rebuildProfilesList(m_hasInitialProfile ? deriveFromPreviousMeta() : autoGeneratedMeta());
    enableControls(false);
    updateGenerator();
}

void PasswordGeneratorWidget::saveSettings()
{
    // The password options are kept in profiles, not here

    // Diceware config
    config()->set(Config::PasswordGenerator_WordCount, m_ui->spinBoxWordCount->value());
    config()->set(Config::PasswordGenerator_WordSeparator, m_ui->editWordSeparator->text());
    config()->set(Config::PasswordGenerator_WordList, m_ui->comboBoxWordList->currentData());
    config()->set(Config::PasswordGenerator_WordCase, m_ui->wordCaseComboBox->currentIndex());

    // Password or diceware?
    config()->set(Config::PasswordGenerator_Type, m_ui->tabWidget->currentIndex());
}

void PasswordGeneratorWidget::setInitialPassword(const QString& password)
{
    if (password.isEmpty()) {
        return;
    }
    m_hasInitialProfile = true;
    m_initialProfile = PwProfile::deriveFromPassword(password);
    rebuildProfilesList(deriveFromPreviousMeta());
    enableControls(false);
    updateGenerator();
}

void PasswordGeneratorWidget::setStandaloneMode(bool standalone)
{
    m_standalone = standalone;
    if (standalone) {
        m_ui->buttonApply->setVisible(false);
        setPasswordVisible(true);
    } else {
        m_ui->buttonApply->setVisible(true);
    }
}

QString PasswordGeneratorWidget::getGeneratedPassword()
{
    return m_ui->editNewPassword->text();
}

PwProfile PasswordGeneratorWidget::currentProfile() const
{
    PwProfile p;
    p.name = m_ui->comboProfiles->currentText();
    p.generatorType = m_ui->radioPattern->isChecked() ? PwProfile::GeneratorType::Pattern
                                                      : PwProfile::GeneratorType::CharSet;
    p.length = m_ui->spinBoxLength->value();

    PwCharSet& pcs = p.charSet;
    pcs.clear();
    if (m_ui->checkUpperCase->isChecked()) {
        pcs.add(PwCharSet::UpperCase);
    }
    if (m_ui->checkLowerCase->isChecked()) {
        pcs.add(PwCharSet::LowerCase);
    }
    if (m_ui->checkDigits->isChecked()) {
        pcs.add(PwCharSet::Digits);
    }
    if (m_ui->checkSpecial->isChecked()) {
        pcs.add(PwCharSet::Special);
    }
    if (m_ui->checkLatin1S->isChecked()) {
        pcs.add(PwCharSet::Latin1S);
    }
    if (m_ui->checkMinus->isChecked()) {
        pcs.add(QChar('-'));
    }
    if (m_ui->checkUnderline->isChecked()) {
        pcs.add(QChar('_'));
    }
    if (m_ui->checkSpace->isChecked()) {
        pcs.add(QChar(' '));
    }
    if (m_ui->checkBrackets->isChecked()) {
        pcs.add(PwCharSet::Brackets);
    }
    pcs.add(m_ui->editCustomChars->text());

    p.pattern = m_ui->editPattern->text();
    p.patternPermutePassword = m_ui->checkPatternPermute->isChecked();
    p.collectUserEntropy = m_ui->checkEntropy->isChecked();
    p.noRepeatingCharacters = m_ui->checkNoRepeat->isChecked();
    p.excludeLookAlike = m_ui->checkExcludeLookAlike->isChecked();
    p.excludeCharacters = m_ui->editExcludeChars->text();
    return p;
}

void PasswordGeneratorWidget::setProfileOptions(const PwProfile& profile)
{
    UpdateBlocker blocker(m_blockUiUpdate);

    m_ui->radioCharSet->setChecked(profile.generatorType != PwProfile::GeneratorType::Pattern);
    m_ui->radioPattern->setChecked(profile.generatorType == PwProfile::GeneratorType::Pattern);

    m_ui->spinBoxLength->setValue(profile.length);

    PwCharSet pcs(profile.charSet.toString());
    m_ui->checkUpperCase->setChecked(pcs.removeIfAllExist(PwCharSet::UpperCase));
    m_ui->checkLowerCase->setChecked(pcs.removeIfAllExist(PwCharSet::LowerCase));
    m_ui->checkDigits->setChecked(pcs.removeIfAllExist(PwCharSet::Digits));
    m_ui->checkSpecial->setChecked(pcs.removeIfAllExist(PwCharSet::Special));
    m_ui->checkLatin1S->setChecked(pcs.removeIfAllExist(PwCharSet::Latin1S));
    m_ui->checkMinus->setChecked(pcs.removeIfAllExist(QStringLiteral("-")));
    m_ui->checkUnderline->setChecked(pcs.removeIfAllExist(QStringLiteral("_")));
    m_ui->checkSpace->setChecked(pcs.removeIfAllExist(QStringLiteral(" ")));
    m_ui->checkBrackets->setChecked(pcs.removeIfAllExist(PwCharSet::Brackets));
    m_ui->editCustomChars->setText(pcs.toString());

    m_ui->editPattern->setText(profile.pattern);
    m_ui->checkPatternPermute->setChecked(profile.patternPermutePassword);
    m_ui->checkEntropy->setChecked(profile.collectUserEntropy);
    m_ui->checkNoRepeat->setChecked(profile.noRepeatingCharacters);
    m_ui->checkExcludeLookAlike->setChecked(profile.excludeLookAlike);
    m_ui->editExcludeChars->setText(profile.excludeCharacters);
}

void PasswordGeneratorWidget::rebuildProfilesList(const QString& select)
{
    UpdateBlocker blocker(m_blockUiUpdate);

    int selectIndex = -1;
    const PwProfile* selectProfile = nullptr;

    const QList<PwProfile> profiles = PwProfiles::allProfiles();
    const PwProfile autoProfile = PwProfiles::autoGeneratedProfile();

    auto* combo = m_ui->comboProfiles;
    combo->clear();

    auto addItem = [&](const QString& name, const PwProfile* profile) {
        combo->addItem(name);
        if (name == select) {
            selectIndex = combo->count() - 1;
            selectProfile = profile;
        }
    };

    addItem(customMeta(), nullptr);
    if (m_hasInitialProfile) {
        addItem(deriveFromPreviousMeta(), &m_initialProfile);
    }
    addItem(autoGeneratedMeta(), &autoProfile);
    for (const auto& profile : profiles) {
        addItem(profile.name, &profile);
    }

    combo->setCurrentIndex(selectIndex >= 0 ? selectIndex : 0);
    if (selectProfile) {
        setProfileOptions(*selectProfile);
    }
}

void PasswordGeneratorWidget::enableControls(bool switchToCustomProfile)
{
    if (m_blockUiUpdate != 0) {
        return;
    }
    UpdateBlocker blocker(m_blockUiUpdate);

    if (switchToCustomProfile) {
        m_ui->comboProfiles->setCurrentIndex(0);
    }

    const QString profile = m_ui->comboProfiles->currentText();
    m_ui->buttonProfileDelete->setEnabled(profile != customMeta() && profile != deriveFromPreviousMeta()
                                          && profile != autoGeneratedMeta() && !PwProfiles::isBuiltInProfile(profile));

    const bool charSet = m_ui->radioCharSet->isChecked();
    for (auto* w : std::initializer_list<QWidget*>{m_ui->labelLength,
                                                   m_ui->spinBoxLength,
                                                   m_ui->checkUpperCase,
                                                   m_ui->checkLowerCase,
                                                   m_ui->checkDigits,
                                                   m_ui->checkMinus,
                                                   m_ui->checkUnderline,
                                                   m_ui->checkSpace,
                                                   m_ui->checkSpecial,
                                                   m_ui->checkBrackets,
                                                   m_ui->checkLatin1S,
                                                   m_ui->labelCustomChars,
                                                   m_ui->editCustomChars}) {
        w->setEnabled(charSet);
    }

    const bool pattern = m_ui->radioPattern->isChecked();
    m_ui->editPattern->setEnabled(pattern);
    m_ui->checkPatternPermute->setEnabled(pattern);

    const bool reducing = m_ui->checkExcludeLookAlike->isChecked() || m_ui->checkNoRepeat->isChecked()
                          || !m_ui->editExcludeChars->text().isEmpty();
    m_ui->optionsTabWidget->setTabText(m_ui->optionsTabWidget->indexOf(m_ui->advancedTab),
                                       reducing ? m_advancedTabText + " (!)" : m_advancedTabText);
}

void PasswordGeneratorWidget::optionChanged()
{
    if (m_blockUiUpdate != 0) {
        return;
    }
    enableControls(true);
    updateGenerator();
}

void PasswordGeneratorWidget::profileSelected()
{
    if (m_blockUiUpdate != 0) {
        return;
    }

    const QString name = m_ui->comboProfiles->currentText();
    if (name == customMeta()) {
        // Keep the current settings
    } else if (name == deriveFromPreviousMeta()) {
        setProfileOptions(m_initialProfile);
    } else if (name == autoGeneratedMeta()) {
        setProfileOptions(PwProfiles::autoGeneratedProfile());
    } else {
        const auto profiles = PwProfiles::allProfiles();
        const int i = PwProfiles::findProfile(profiles, name, Qt::CaseSensitive);
        if (i >= 0) {
            setProfileOptions(profiles[i]);
        }
    }

    enableControls(false);
    updateGenerator();
}

void PasswordGeneratorWidget::saveProfile()
{
    QStringList names{autoGeneratedMeta()};
    for (const auto& p : PwProfiles::userProfiles()) {
        names << p.name;
    }

    // As KeePass 2.x: the name field starts empty
    QInputDialog dialog(this);
    dialog.setWindowTitle(tr("Save as Profile"));
    dialog.setLabelText(tr("Enter a name for the new profile or select an existing profile to overwrite it:"));
    dialog.setComboBoxItems(names);
    dialog.setComboBoxEditable(true);
    dialog.setTextValue(QString());
    if (dialog.exec() != QDialog::Accepted) {
        return;
    }
    const QString name = dialog.textValue().trimmed();

    if (name.isEmpty() || name.compare(customMeta(), Qt::CaseInsensitive) == 0
        || name.compare(deriveFromPreviousMeta(), Qt::CaseInsensitive) == 0 || PwProfiles::isBuiltInProfile(name)) {
        MessageBox::warning(this, tr("Save as Profile"), tr("The entered name is invalid and cannot be used."));
        return;
    }

    PwProfile profile = currentProfile();
    profile.name = name;

    if (name.compare(autoGeneratedMeta(), Qt::CaseInsensitive) == 0) {
        PwProfiles::setAutoGeneratedProfile(profile);
        rebuildProfilesList(autoGeneratedMeta());
    } else {
        auto profiles = PwProfiles::userProfiles();
        const int i = PwProfiles::findProfile(profiles, name, Qt::CaseInsensitive);
        if (i >= 0) {
            profiles[i] = profile;
        } else {
            profiles << profile;
        }
        PwProfiles::setUserProfiles(profiles);
        rebuildProfilesList(name);
    }
    enableControls(false);
}

void PasswordGeneratorWidget::deleteProfile()
{
    const QString name = m_ui->comboProfiles->currentText();
    if (name == customMeta() || name == deriveFromPreviousMeta() || name == autoGeneratedMeta()
        || PwProfiles::isBuiltInProfile(name)) {
        return;
    }

    auto profiles = PwProfiles::userProfiles();
    const int i = PwProfiles::findProfile(profiles, name, Qt::CaseSensitive);
    if (i < 0) {
        return;
    }
    profiles.removeAt(i);
    PwProfiles::setUserProfiles(profiles);

    rebuildProfilesList(customMeta());
    enableControls(false);
}

void PasswordGeneratorWidget::importProfiles()
{
    const QString filter = QString("%1 (*.xml);;%2 (*)").arg(tr("KeePass 2.x configuration"), tr("All files"));
    const QString filePath =
        fileDialog()->getOpenFileName(this, tr("Import Password Generator Profiles"), "", filter);
    if (filePath.isEmpty()) {
        return;
    }

    const auto imported = PwProfiles::readKeePassConfig(filePath);
    if (!imported.errorString.isEmpty()) {
        MessageBox::critical(this,
                             tr("Import Password Generator Profiles"),
                             tr("The profiles could not be read:\n%1").arg(imported.errorString));
        return;
    }

    if (imported.userProfiles.isEmpty() && !imported.hasAutoProfile) {
        QString text = tr("The file contains no password generator profiles.");
        if (!imported.skippedProfiles.isEmpty()) {
            text += "\n\n"
                    + tr("These profiles use a plugin algorithm and were skipped:\n%1")
                          .arg(imported.skippedProfiles.join("\n"));
        }
        MessageBox::information(this, tr("Import Password Generator Profiles"), text);
        return;
    }

    // Profiles with the same name are replaced
    auto profiles = PwProfiles::userProfiles();
    int count = 0;
    QStringList builtInNames;
    for (const auto& p : imported.userProfiles) {
        if (PwProfiles::isBuiltInProfile(p.name)) {
            builtInNames << p.name;
            continue;
        }
        const int i = PwProfiles::findProfile(profiles, p.name, Qt::CaseInsensitive);
        if (i >= 0) {
            profiles[i] = p;
        } else {
            profiles << p;
        }
        ++count;
    }
    PwProfiles::setUserProfiles(profiles);

    bool autoReplaced = false;
    if (imported.hasAutoProfile) {
        auto answer = MessageBox::question(
            this,
            tr("Import Password Generator Profiles"),
            tr("The file also contains settings for %1.\nDo you want to replace the current settings with them?")
                .arg(autoGeneratedMeta()),
            MessageBox::Replace | MessageBox::Cancel,
            MessageBox::Cancel);
        if (answer == MessageBox::Replace) {
            PwProfiles::setAutoGeneratedProfile(imported.autoProfile);
            autoReplaced = true;
        }
    }

    QString text = tr("%n profile(s) imported.", "", count);
    if (autoReplaced) {
        text += "\n" + tr("The settings for %1 were replaced.").arg(autoGeneratedMeta());
    }
    if (!imported.skippedProfiles.isEmpty()) {
        text += "\n\n"
                + tr("These profiles use a plugin algorithm and were skipped:\n%1")
                      .arg(imported.skippedProfiles.join("\n"));
    }
    if (!builtInNames.isEmpty()) {
        text += "\n\n"
                + tr("These profiles have the name of a built-in profile and were skipped:\n%1")
                      .arg(builtInNames.join("\n"));
    }
    MessageBox::information(this, tr("Import Password Generator Profiles"), text);

    rebuildProfilesList(m_ui->comboProfiles->currentText());
    enableControls(false);
}

void PasswordGeneratorWidget::generatePassword(const QByteArray& userEntropy)
{
    QString error;
    const QString password = PwGenerator::generateAcceptable(
        currentProfile(), userEntropy, nullptr, &error, [this](const QString& pw) {
            return askAcceptPlaceholderPassword(this, pw);
        });

    m_lastError = error;
    m_generatedWithEntropy = !userEntropy.isEmpty() && error.isEmpty();
    if (m_ui->editNewPassword->text() == password) {
        updatePasswordStrength();
    } else {
        m_ui->editNewPassword->setText(password);
    }
}

void PasswordGeneratorWidget::regeneratePassword()
{
    if (m_ui->tabWidget->currentIndex() == Password) {
        generatePassword({});
    } else {
        m_lastError.clear();
        m_generatedWithEntropy = false;
        m_ui->editNewPassword->setText(m_dicewareGenerator->generatePassphrase());
    }
}

void PasswordGeneratorWidget::generateClicked()
{
    if (m_ui->tabWidget->currentIndex() == Password && m_ui->checkEntropy->isChecked()) {
        // As KeePass 2.x: when the entropy dialog is cancelled, the password is
        // generated without user entropy
        QByteArray entropy = EntropyDialog::collectEntropyIfEnabled(currentProfile(), this);
        generatePassword(entropy);
        entropy.fill('\0');
        return;
    }
    regeneratePassword();
}

bool PasswordGeneratorWidget::ensureUserEntropy()
{
    if (m_ui->tabWidget->currentIndex() != Password || !m_ui->checkEntropy->isChecked() || m_generatedWithEntropy) {
        return true;
    }

    QByteArray entropy = EntropyDialog::collectEntropyIfEnabled(currentProfile(), this);
    if (entropy.isEmpty()) {
        // Cancelled: as KeePass 2.x, use a password without user entropy
        return true;
    }
    generatePassword(entropy);
    entropy.fill('\0');
    return !m_ui->editNewPassword->text().isEmpty();
}

void PasswordGeneratorWidget::updateButtonsEnabled(const QString& password)
{
    if (!m_standalone) {
        m_ui->buttonApply->setEnabled(!password.isEmpty());
    }
    m_ui->buttonCopy->setEnabled(!password.isEmpty());
}

void PasswordGeneratorWidget::updatePasswordStrength()
{
    const bool passwordTab = m_ui->tabWidget->currentIndex() != Diceware;

    // Calculate the password / passphrase health
    PasswordHealth passwordHealth(0);
    if (!passwordTab) {
        passwordHealth.init(m_dicewareGenerator->estimateEntropy());
    } else {
        passwordHealth = PasswordHealth(m_ui->editNewPassword->text());
    }

    // Update the entropy text labels
    const QString entropy = passwordTab ? QString::number(qRound(passwordHealth.entropy()))
                                        : QString::number(passwordHealth.entropy(), 'f', 2);
    m_ui->entropyLabel->setText(tr("Entropy: %1 bit").arg(entropy));
    m_ui->entropyProgressBar->setValue(std::min(int(passwordHealth.entropy()), m_ui->entropyProgressBar->maximum()));

    // Update the visual strength meter
    QString style = m_ui->entropyProgressBar->styleSheet();
    QRegularExpression re("(QProgressBar::chunk\\s*\\{.*?background-color:)[^;]+;",
                          QRegularExpression::CaseInsensitiveOption | QRegularExpression::DotMatchesEverythingOption);
    style.replace(re, "\\1 %1;");

    StateColorPalette statePalette;
    switch (passwordHealth.quality()) {
    case PasswordHealth::Quality::Bad:
    case PasswordHealth::Quality::Poor:
        m_ui->entropyProgressBar->setStyleSheet(
            style.arg(statePalette.color(StateColorPalette::HealthCritical).name()));
        m_ui->strengthLabel->setText(tr("Password Quality: %1").arg(tr("Poor", "Password quality")));
        break;

    case PasswordHealth::Quality::Weak:
        m_ui->entropyProgressBar->setStyleSheet(style.arg(statePalette.color(StateColorPalette::HealthBad).name()));
        m_ui->strengthLabel->setText(tr("Password Quality: %1").arg(tr("Weak", "Password quality")));
        break;

    case PasswordHealth::Quality::Good:
        m_ui->entropyProgressBar->setStyleSheet(style.arg(statePalette.color(StateColorPalette::HealthOk).name()));
        m_ui->strengthLabel->setText(tr("Password Quality: %1").arg(tr("Good", "Password quality")));
        break;

    case PasswordHealth::Quality::Excellent:
        m_ui->entropyProgressBar->setStyleSheet(
            style.arg(statePalette.color(StateColorPalette::HealthExcellent).name()));
        m_ui->strengthLabel->setText(tr("Password Quality: %1").arg(tr("Excellent", "Password quality")));
        break;
    }

    // Show why no password was generated
    if (passwordTab && m_ui->editNewPassword->text().isEmpty() && !m_lastError.isEmpty()) {
        m_ui->strengthLabel->setText(m_lastError.section("\n\n", -1));
    }
}

void PasswordGeneratorWidget::updatePasswordLengthLabel(const QString& password)
{
    m_ui->passwordLengthLabel->setText(tr("Characters: %1").arg(QString::number(password.length())));
}

void PasswordGeneratorWidget::applyPassword()
{
    if (!ensureUserEntropy()) {
        return;
    }
    stopPreview();
    saveSettings();
    m_passwordGenerated = true;
    emit appliedPassword(m_ui->editNewPassword->text());
    emit closed();
}

void PasswordGeneratorWidget::copyPassword()
{
    if (!ensureUserEntropy()) {
        return;
    }
    clipboard()->setText(m_ui->editNewPassword->text());
}

void PasswordGeneratorWidget::passphraseLengthChanged(int length)
{
    m_ui->spinBoxWordCount->blockSignals(true);
    m_ui->sliderWordCount->blockSignals(true);

    m_ui->spinBoxWordCount->setValue(length);
    m_ui->sliderWordCount->setValue(length);

    m_ui->spinBoxWordCount->blockSignals(false);
    m_ui->sliderWordCount->blockSignals(false);

    updateGenerator();
}

void PasswordGeneratorWidget::setPasswordVisible(bool visible)
{
    m_ui->editNewPassword->setShowPassword(visible);
}

bool PasswordGeneratorWidget::isPasswordVisible() const
{
    return m_ui->editNewPassword->isPasswordVisible();
}

bool PasswordGeneratorWidget::isPasswordGenerated() const
{
    return m_passwordGenerated;
}

void PasswordGeneratorWidget::removeCustomWordList()
{
    if (m_ui->comboBoxWordList->currentIndex() < m_firstCustomWordlistIndex) {
        return;
    }

    auto wordlist = m_ui->comboBoxWordList->currentText();
    auto result = MessageBox::question(this,
                                       tr("Confirm Remove Wordlist"),
                                       tr("Do you really want to remove the wordlist \"%1\"?").arg(wordlist),
                                       MessageBox::Remove | MessageBox::Cancel,
                                       MessageBox::Cancel);

    if (result == MessageBox::Remove) {
        QFile file(m_ui->comboBoxWordList->currentData().toString());
        if (file.exists() && !file.remove()) {
            MessageBox::critical(this, tr("Failed to delete wordlist"), file.errorString());
        }

        m_ui->comboBoxWordList->removeItem(m_ui->comboBoxWordList->currentIndex());
        updateGenerator();
    }
}

void PasswordGeneratorWidget::addWordList()
{
    auto filter = QString("%1 (*.txt *.asc *.wordlist);;%2 (*)").arg(tr("Wordlists"), tr("All files"));
    auto filePath = fileDialog()->getOpenFileName(this, tr("Select Custom Wordlist"), "", filter);
    if (filePath.isEmpty()) {
        return;
    }

    // create directory for user-specified wordlists, if necessary
    QDir destDir(resources()->userWordlistPath(""));
    destDir.mkpath(".");

    // check if destination wordlist already exists
    QString fileName = QFileInfo(filePath).fileName();
    QString destPath = destDir.absolutePath() + QDir::separator() + fileName;
    QFile dest(destPath);
    if (dest.exists()) {
        auto response = MessageBox::warning(this,
                                            tr("Overwrite Wordlist?"),
                                            tr("Wordlist \"%1\" already exists as a custom wordlist.\n"
                                               "Do you want to overwrite it?")
                                                .arg(fileName),
                                            MessageBox::Overwrite | MessageBox::Cancel,
                                            MessageBox::Cancel);
        if (response != MessageBox::Overwrite) {
            return;
        }
        if (!dest.remove()) {
            MessageBox::critical(this, tr("Failed to delete wordlist"), dest.errorString());
            return;
        }
    }

    // copy wordlist to destination path and add corresponding item to the combo box
    QFile file(filePath);
    if (!file.copy(destPath)) {
        MessageBox::critical(this, tr("Failed to add wordlist"), file.errorString());
        return;
    }

    auto index = m_ui->comboBoxWordList->findData(destPath);
    if (index == -1) {
        m_ui->comboBoxWordList->addItem(fileName, destPath);
        index = m_ui->comboBoxWordList->count() - 1;
    }
    m_ui->comboBoxWordList->setCurrentIndex(index);

    // update the password generator
    updateGenerator();
}

void PasswordGeneratorWidget::updateGenerator()
{
    if (m_blockUiUpdate != 0) {
        return;
    }

    if (m_ui->tabWidget->currentIndex() == Password) {
        m_ui->buttonGenerate->setEnabled(true);
    } else {
        m_dicewareGenerator->setWordCase(
            static_cast<PassphraseGenerator::PassphraseWordCase>(m_ui->wordCaseComboBox->currentData().toInt()));

        m_dicewareGenerator->setWordCount(m_ui->spinBoxWordCount->value());
        auto path = m_ui->comboBoxWordList->currentData().toString();
        if (m_ui->comboBoxWordList->currentIndex() < m_firstCustomWordlistIndex) {
            path = resources()->wordlistPath(path);
            m_ui->buttonDeleteWordList->setEnabled(false);
        } else {
            m_ui->buttonDeleteWordList->setEnabled(true);
        }
        m_dicewareGenerator->setWordList(path);

        m_dicewareGenerator->setWordSeparator(m_ui->editWordSeparator->text());

        m_ui->labelWordListWarning->setVisible(!m_dicewareGenerator->isWordListValid());
        m_ui->buttonGenerate->setEnabled(true);
    }

    regeneratePassword();
}

void PasswordGeneratorWidget::optionsTabChanged()
{
    stopPreview();
    if (m_ui->optionsTabWidget->currentWidget() == m_ui->previewTab) {
        startPreview();
    }
}

void PasswordGeneratorWidget::startPreview()
{
    m_ui->textPreview->setPlainText(tr("Please wait") + "...");
    setEstimatedQuality(0, 0, false);

    m_previewProfile = currentProfile();
    // As KeePass 2.x: the stand-alone generator collects the user entropy for the preview
    m_previewEntropy = m_standalone ? EntropyDialog::collectEntropyIfEnabled(m_previewProfile, this) : QByteArray();
    m_previewList.clear();
    m_previewQualitySum = 0;
    m_previewCount = 0;
    m_previewAcceptAlways = false;
    m_previewBusy = false;
    m_previewElapsed.start();
    m_previewTimer.start();
}

void PasswordGeneratorWidget::stopPreview()
{
    m_previewTimer.stop();
    m_previewEntropy.fill('\0');
    m_previewEntropy.clear();
}

void PasswordGeneratorWidget::previewStep()
{
    if (m_previewBusy) {
        return;
    }
    m_previewBusy = true;

    bool finished = false;
    QElapsedTimer slice;
    slice.start();
    while (slice.elapsed() < PreviewSliceMs) {
        if (m_previewElapsed.elapsed() >= PreviewDurationMs && m_previewCount >= 2) {
            finished = true;
            break;
        }

        const bool acceptAlwaysBefore = m_previewAcceptAlways;
        QString error;
        // The timer must not run while a question is shown
        m_previewTimer.stop();
        const QString password = PwGenerator::generateAcceptable(
            m_previewProfile,
            m_previewEntropy,
            nullptr,
            &error,
            [this](const QString& pw) { return askAcceptPlaceholderPassword(this, pw); },
            &m_previewAcceptAlways);
        if (m_ui->optionsTabWidget->currentWidget() != m_ui->previewTab) {
            // The user left the preview while a question was shown
            m_previewBusy = false;
            return;
        }
        m_previewTimer.start();
        if (m_previewAcceptAlways && !acceptAlwaysBefore) {
            m_previewElapsed.restart(); // The question took time
        }

        if (!error.isEmpty()) {
            m_previewList = QStringList{error};
            m_previewQualitySum = -1;
            finished = true;
            break;
        }

        if (m_previewQualitySum >= 0) {
            if (PwGenerator::hasPlaceholderVariant(password, nullptr)) {
                m_previewQualitySum = -1;
            } else {
                m_previewQualitySum += QualityEstimation::estimatePasswordBits(password);
            }
        }

        if (m_previewCount < MaxPreviewPasswords) {
            m_previewList << password;
            if (m_previewCount == (MaxPreviewPasswords - 1)) {
                m_ui->textPreview->setPlainText(m_previewList.join("\n"));
            }
        }
        ++m_previewCount;
    }

    if (finished) {
        stopPreview();
        m_ui->textPreview->setPlainText(m_previewList.join("\n"));
        setEstimatedQuality(m_previewQualitySum, m_previewCount, true);
    } else {
        setEstimatedQuality(m_previewQualitySum, m_previewCount, false);
    }
    m_previewBusy = false;
}

void PasswordGeneratorWidget::setEstimatedQuality(qint64 qualitySum, int count, bool final)
{
    const bool hasSum = qualitySum >= 0;
    const QString bits = (hasSum && count != 0)
                             ? QString::number(qRound64(static_cast<double>(qualitySum) / count))
                             : QStringLiteral("?");
    m_ui->labelQuality->setText(tr("Average estimated quality: %1 bits").arg(bits)
                                + (final ? QStringLiteral(".") : QStringLiteral("... ") + tr("Please wait") + "..."));
    m_ui->labelQuality->setEnabled(hasSum);
}
