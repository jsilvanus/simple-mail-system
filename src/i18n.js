// Interface strings. Finnish is the default; English is available with /lang/en.
// Keys are shared by the server pages and the push notice.

export const LANGS = ['fi', 'en'];
export const DEFAULT_LANG = 'fi';

const STRINGS = {
  fi: {
    appName: 'Postify',
    signIn: 'Kirjaudu sisään',
    signOut: 'Kirjaudu ulos',
    tagline: 'Lue ryhmiesi postilaatikot.',
    mailboxes: 'Postilaatikot',
    messagesCount: (n) => (n === 1 ? '1 viesti' : `${n} viestiä`),
    notificationsOn: 'Ota ilmoitukset käyttöön',
    notificationsDone: 'Ilmoitukset ovat päällä.',
    notificationsDenied: 'Ilmoituksia ei sallittu.',
    notificationsUnavailable: 'Ilmoitukset eivät ole käytettävissä.',
    notificationsFailed: 'Ilmoitusten käyttöönotto epäonnistui.',
    subject: 'Aihe',
    from: 'Lähettäjä',
    to: 'Vastaanottaja',
    received: 'Vastaanotettu (UTC)',
    noSubject: '(ei aihetta)',
    noMessages: 'Ei viestejä.',
    search: 'Hae',
    searchPlaceholder: 'Hae aiheesta ja tekstistä',
    allMailboxes: 'Kaikki postilaatikot',
    attachments: 'Liitteet',
    attachmentsNotShown: '(ei näytetä tässä)',
    back: 'Takaisin:',
    notFound: 'Ei löytynyt',
    signInFailed: 'Kirjautuminen epäonnistui',
    tryAgain: 'Yritä uudelleen.',
    noAccessTitle: 'Tällä tilillä ei ole postilaatikoita',
    noAccessBody: 'Pyydä ylläpitäjää myöntämään pääsy.',
    loginPrompt: 'Lue postia ryhmille, joihin kuulut.',
    pushTitle: 'Postify',
    pushBody: (mailbox) => `Uutta postia: ${mailbox}`,
    langLabel: 'Kieli',
  },
  en: {
    appName: 'Postify',
    signIn: 'Sign in',
    signOut: 'Log out',
    tagline: 'Read mail for your groups.',
    mailboxes: 'Mailboxes',
    messagesCount: (n) => `${n} message${n === 1 ? '' : 's'}`,
    notificationsOn: 'Turn on notifications',
    notificationsDone: 'Notifications are on.',
    notificationsDenied: 'Notifications were not allowed.',
    notificationsUnavailable: 'Notifications are not available here.',
    notificationsFailed: 'Could not turn on notifications.',
    subject: 'Subject',
    from: 'From',
    to: 'To',
    received: 'Received (UTC)',
    noSubject: '(no subject)',
    noMessages: 'No messages.',
    search: 'Search',
    searchPlaceholder: 'Search subject and text',
    allMailboxes: 'All mailboxes',
    attachments: 'Attachments',
    attachmentsNotShown: '(not shown here)',
    back: 'Back to',
    notFound: 'Not found',
    signInFailed: 'Sign-in failed',
    tryAgain: 'Please try again.',
    noAccessTitle: 'No mailboxes for this account',
    noAccessBody: 'Ask an administrator to grant access.',
    loginPrompt: 'Read mail for the groups you belong to.',
    pushTitle: 'Postify',
    pushBody: (mailbox) => `New mail in ${mailbox}`,
    langLabel: 'Language',
  },
};

/** Language from the postify_lang cookie; Finnish unless English was chosen. */
export function langFrom(cookieValue) {
  return cookieValue === 'en' ? 'en' : DEFAULT_LANG;
}

export function t(lang, key, ...args) {
  const table = STRINGS[lang] ?? STRINGS[DEFAULT_LANG];
  const v = table[key] ?? STRINGS[DEFAULT_LANG][key];
  return typeof v === 'function' ? v(...args) : v;
}
