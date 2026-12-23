// The issuer's own pages — sign in (a mailed code, a passkey, Google; no
// passwords), connect a device, manage passkeys. Server-rendered HTML
// in the browser's language (nl/fr/en), light or dark. The only scripts are
// /passkey.js (passkeys need the browser's WebAuthn API), on the pages that
// offer them, and Cloudflare's Turnstile on the sign-in form when it's on.

import { TURNSTILE_ORIGIN, TURNSTILE_SCRIPT } from './turnstile';

type Lang = 'nl' | 'fr' | 'en';

const T = {
  nl: {
    signIn: 'Aanmelden',
    email: 'E-mailadres',
    name: 'Naam',
    withGoogle: 'Aanmelden met Google',
    or: 'of',
    code: 'Code',
    deviceTitle: 'Toestel koppelen',
    deviceText: 'Vul de code in die op het toestel staat.',
    next: 'Verder',
    deviceConfirm: (client: string) => `Aanmelden op een toestel van ${client}?`,
    deviceConfirmText: 'Doe dit alleen voor een toestel dat voor je staat en waarop je deze code net zag.',
    allow: 'Toestaan',
    deny: 'Weigeren',
    consentTitle: 'Toestemming',
    consentAsk: (host: string) => `Aanmelden bij ${host}?`,
    consentShares: (email: string) => `Deze app krijgt dan je naam en je e-mailadres (${email}).`,
    consentText: 'We vragen dit één keer per app. Ga alleen verder als je deze app vertrouwt.',
    consentContinue: 'Doorgaan',
    consentCancel: 'Annuleren',
    deviceDone: 'Het toestel is aangemeld. Je kan dit venster sluiten.',
    deviceDenied: 'Geweigerd. Het toestel wordt niet aangemeld.',
    signedInAs: (email: string) => `Aangemeld als ${email}.`,
    signOut: 'Afmelden',
    signedOut: 'Je bent afgemeld.',
    logoutConfirm: (host: string) => `Afmelden bij ${host}?`,
    logoutConfirmText: 'Een toepassing vraagt om je af te melden. Wil je dat?',
    mailTokenReuseSubject: 'Je bent afgemeld in een toepassing',
    mailTokenReuse: (client: string, accountUrl: string) => `Een oude aanmeldsleutel voor ${client} werd opnieuw gebruikt. Daarom ben je daar voor de zekerheid afgemeld: meld je gewoon opnieuw aan.\n\nGebeurt dit vaker of vertrouw je het niet? Kijk je account na op ${accountUrl}.`,
    withPasskey: 'Aanmelden met een passkey',
    passkeyRefused: 'Er werd geen passkey gebruikt: geannuleerd, of dit venster liet het niet toe. Probeer opnieuw, open de pagina in je browser of meld je aan met je e-mailadres.',
    accountTitle: 'Je account',
    passkeysTitle: 'Passkeys',
    passkeysIntro: 'Met een passkey meld je je aan met je vingerafdruk, je gezicht of de pincode van je toestel - zonder wachtwoord.',
    noPasskeys: 'Nog geen passkeys.',
    googleTitle: 'Google',
    googleLinkedText: 'Je kunt je ook aanmelden met je Google-account.',
    unlinkGoogle: 'Google ontkoppelen',
    linkGoogle: 'Google koppelen',
    googleNotLinkedText: 'Koppel je Google-account om je daarmee aan te melden.',
    googleUnlinked: 'Google is ontkoppeld. Je meldt je nog aan met een code per e-mail of een passkey.',
    addPasskey: 'Passkey toevoegen',
    passkeyAdded: 'Passkey toegevoegd.',
    passkeyMeta: (created: string, used: string | null) => `Toegevoegd op ${created}` + (used ? ` · laatst gebruikt op ${used}` : ''),
    rename: 'Naam wijzigen',
    remove: 'Verwijderen',
    passkeyName: 'Naam',
    passkeyUnsupported: 'Deze browser ondersteunt geen passkeys.',
    offerTitle: 'Sneller aanmelden met een passkey?',
    offerText: 'Meld je voortaan aan met je vingerafdruk, je gezicht of de pincode van dit toestel - zonder wachtwoord. Je huidige manier van aanmelden blijft ook werken.',
    notNow: 'Niet nu',
    mailPasskeySubject: 'Nieuwe passkey voor je account',
    mailPasskey: (name: string, accountUrl: string) => `Er werd een passkey ("${name}") aan je account toegevoegd.\n\nWas jij dat niet? Verwijder hem meteen op ${accountUrl}.`,
    mailGoogleLinkedSubject: 'Google gekoppeld aan je account',
    mailGoogleLinked: (accountUrl: string) => `Je kunt je voortaan ook aanmelden met je Google-account met dit e-mailadres.\n\nWas jij dat niet? Meld het meteen aan de beheerder van de toepassing waarvoor je je aanmeldt, en kijk je account na op ${accountUrl}.`,
    accessTitle: "Geen toegang",
    accessRequestButton: "Toegang vragen",
    manageIntro: "Alleen wie hier met toegang staat, kan zich aanmelden.",
    manageOpen: "Deze toepassing is open: iedereen kan zich aanmelden. De lijst hieronder geldt pas als ze afgeschermd wordt.",
    requestsTitle: "Aanvragen",
    noRequests: "Geen openstaande aanvragen.",
    assignedTitle: "Met toegang",
    approve: "Toestaan",
    refuse: "Weigeren",
    removeAccess: "Verwijderen",
    makeAdmin: "Beheerder maken",
    makeMember: "Geen beheerder meer",
    adminBadge: "beheerder",
    you: "jij",
    addTitle: "Iemand toevoegen",
    add: "Toevoegen",
    manageApps: "Toepassingen die je beheert",
    lastUsed: (when: string) => `Laatst gebruikt op ${when}`,
    neverUsed: 'Nog niet gebruikt',
    accessText: (client: string) => `Je hebt nog geen toegang tot ${client}. Vraag de beheerder om je toe te voegen.`,
    accessRequested: (client: string) => `Je aanvraag voor ${client} is verstuurd. Je krijgt een e-mail zodra een beheerder je toegang geeft.`,
    accessGuest: (client: string) => `Met een gastaccount heb je geen toegang tot ${client}.`,
    accessAlready: (client: string) => `Je hebt al toegang tot ${client}. Ga terug naar de toepassing en meld je opnieuw aan.`,
    mailAccessRequestSubject: (client: string) => `Aanvraag voor toegang tot ${client}`,
    mailAccessRequest: (name: string, email: string, client: string, url: string) => `${name} (${email}) vraagt toegang tot ${client}.\n\nToestaan of weigeren: ${url}`,
    mailAccessGrantedSubject: (client: string) => `Je hebt toegang tot ${client}`,
    mailAccessGranted: (client: string, url: string | null) => `Een beheerder gaf je toegang tot ${client}.` + (url ? `\n\nMeld je aan op ${url}` : ''),
    manageTitle: (client: string) => `Toegang tot ${client}`,
    mailClientDisabledSubject: (client: string) => `${client} is uitgeschakeld`,
    mailClientDisabled: (client: string, by: string, host: string) => `${by}, beheerder van ${host}, schakelde ${client} uit: aanmelden kan er niet meer.\n\nWordt het nog gebruikt? Neem dan contact op met de beheerder, dan zetten we het terug aan.`,
    addressesTitle: "Adressen",
    redirectLabel: "Redirect-URI’s - één per regel, https",
    logoutLabel: "Adres na afmelden (optioneel)",
    saveUris: "Adressen opslaan",
    urisHint: "Waar deze toepassing na het aanmelden naartoe mag - precies zoals ze het gebruikt. De andere beheerders krijgen een e-mail bij elke wijziging.",
    urisByInstaller: "Deze adressen beheert de installatie zelf (haar installer voegt bv. een eigen domein toe).",
    passkeyRequiredTitle: 'Meld je aan met je passkey',
    passkeyRequiredText: 'Deze toepassing vraagt dat je je aanmeldt met een passkey.',
    passkeyEnrollTitle: 'Voeg een passkey toe',
    passkeyEnrollText: 'Deze toepassing vraagt een passkey. Voeg er nu een toe: daarna meld je je ermee aan, met je vingerafdruk, je gezicht of de pincode van je toestel.',
    passkeyLost: 'Geen passkey meer? Vraag de beheerder van de toepassing om hulp.',
    passkeyRuleTitle: 'Passkey verplicht',
    passkeyRuleText: 'Alleen wie zich met een passkey aanmeldt, kan deze toepassing gebruiken. Wie er nog geen heeft, voegt er een toe bij de volgende aanmelding.',
    passkeyRuleOn: 'Passkey verplicht maken',
    passkeyRuleOff: 'Niet meer verplichten',
    passkeyRuleIsOn: 'Een passkey is verplicht.',
    mailPasskeyRuleSubject: (client: string) => `Passkey-regel van ${client} gewijzigd`,
    mailPasskeyRule: (client: string, by: string, on: boolean, manage: string) => `${by} heeft ${on ? 'een passkey verplicht gemaakt' : 'de verplichte passkey uitgezet'} voor ${client}.\n\nBekijk het op ${manage}`,
    mailPasskeysResetSubject: 'Je passkeys zijn verwijderd',
    mailPasskeysReset: (accountUrl: string) => `Een beheerder heeft op jouw vraag al je passkeys verwijderd. Meld je aan met een code via e-mail en voeg een nieuwe passkey toe op ${accountUrl}.\n\nHeb je dit niet gevraagd? Meld het meteen aan de beheerder.`,
    enrollTitle: 'Maak je passkey',
    enrollText: (email: string, client: string) =>
      `${client} heeft een account voor je klaargezet: <strong>${email}</strong>. Maak nu een passkey: daarmee meld je je voortaan aan, met je vingerafdruk, je gezicht of de pincode van je toestel. Geen wachtwoord, geen code.`,
    enrollUnsupported: 'Deze browser ondersteunt geen passkeys. Open de uitnodiging op een toestel dat dat wel doet (een recente telefoon of computer), of vraag de beheerder om een nieuwe.',
    mailSignInResetSubject: 'Je aanmelding werd opnieuw ingesteld',
    mailSignInReset: (client: string, accountUrl: string) =>
      `Op vraag van de beheerder van ${client} werd je aanmelding opnieuw ingesteld: je vorige passkeys en aanmeldingen zijn verwijderd en er werd een nieuwe passkey toegevoegd.\n\nWas jij dat niet? Meld het meteen aan de beheerder. Je passkeys staan op ${accountUrl}.`,
    sessionsTitle: 'Waar je aangemeld bent',
    sessionsIntro: 'Op deze site. Wie 7 dagen niets doet, wordt afgemeld; na 14 dagen sowieso.',
    thisBrowser: 'deze browser',
    sessionMeta: (since: string, seen: string | null, how: string | null) => [`Sinds ${since}`, seen && `laatst ${seen}`, how].filter(Boolean).join(' · '),
    unknownBrowser: 'Onbekende browser',
    amrLabel: { otp: 'met een code via e-mail', fed: 'met Google', passkey: 'met een passkey', link: 'met een eenmalige link' } as Record<string, string>,
    endSession: 'Afmelden',
    endEverywhere: 'Overal afmelden',
    endEverywhereText: 'Meldt je af in alle andere browsers en in elke toepassing: daar meld je je opnieuw aan.',
    endedEverywhere: 'Je bent overal afgemeld, behalve hier.',
    mailUrisSubject: (client: string) => `Adressen van ${client} gewijzigd`,
    mailUris: (client: string, by: string, uris: string[], url: string) => `${by} wijzigde de adressen waar ${client} na het aanmelden naartoe mag:\n\n${uris.join('\n')}\n\nWas dat niet de bedoeling? Kijk het na op ${url}`,
    notAdminAs: (email: string, client: string) => `Je bent aangemeld als ${email}, en dat account beheert ${client} niet. Kreeg je een e-mail met een aanvraag? Meld je dan aan met het adres waarop je die kreeg.`,
    switchAccount: "Aanmelden met een ander account",
    accessDone: { approved: "Toegestaan. De persoon krijgt een e-mail.", refused: "Aanvraag geweigerd.", removed: "Verwijderd.", role: "Aangepast.", added: "Toegevoegd.", none: "Niets veranderd.", uris: "Adressen opgeslagen.", passkeyOn: "Vanaf nu is een passkey verplicht.", passkeyOff: "Een passkey is niet meer verplicht." },
    securityKey: 'Beveiligingssleutel',
    phone: 'Telefoon',
    kindSecurityKey: (how: string) => `Beveiligingssleutel${how ? ` · ${how}` : ''}`,
    kindSynced: 'Gesynchroniseerd tussen je toestellen',
    kindDevice: 'Alleen op het toestel waarop hij gemaakt werd',
    continueEmail: 'Ga verder met e-mail',
    signInHint: 'We mailen je een code. Nog geen account? Met die code maak je er meteen een.',
    codeTitle: 'Kijk in je mailbox',
    codeText: (email: string) => `We stuurden een code van 6 cijfers naar ${email}. Vul ze hier in, of klik op de link in de mail.`,
    otherAddress: 'Ander e-mailadres',
    nameTitle: 'Welkom',
    nameText: (email: string) => `Er is nog geen account voor ${email}. Hoe heet je?`,
    linkText: (email: string) => `Aanmelden als ${email}?`,
    linkOtherDevice: 'Je opent deze link op een ander toestel of in een andere browser dan waar je de code vroeg. Typ daar de code uit de mail, of meld je hier aan.',
    signInHere: 'Hier aanmelden',
    mailCodeSubject: 'Je aanmeldcode',
    mailCode: (code: string, link: string) => `Je code om je aan te melden: ${code}\n\nOf meld je aan met deze link: ${link}\n\nDe code en de link zijn 15 minuten geldig. Heb je dit niet gevraagd? Dan kan je deze e-mail negeren.`,
    notAdminTool: (email: string) => `Je bent aangemeld als ${email}, en dat adres beheert deze aanmeldserver niet (ADMIN_EMAILS). Een ander adres? Meld je af op /account en meld je aan met dat adres.`,
    errors: {
      botCheck: 'We konden niet nagaan of je geen robot bent. Probeer het opnieuw.',
      urisInvalid: "Geef 1 tot 10 https-adressen, één per regel, zonder #.",
      notAdmin: "Je beheert deze toepassing niet.",
      lastAdmin: "Er moet minstens één beheerder overblijven.",
      tooMany: 'Te veel pogingen. Probeer het over een kwartier opnieuw.',
      emailInvalid: 'Vul een geldig e-mailadres in.',
      nameMissing: 'Vul je naam in.',
      codeInvalid: 'Deze code klopt niet of is verlopen.',
      codeTooMany: 'Te veel foute codes voor dit adres. Probeer het over een uur opnieuw, of meld je aan met je passkey.',
      deviceCode: 'Deze code klopt niet of is verlopen. Kijk nog eens op het toestel.',
      google: 'Aanmelden met Google is niet gelukt.',
      googleUnverified: 'Dit Google-account heeft geen bevestigd e-mailadres.',
      googleLinkFirst: 'Er bestaat al een account met dit e-mailadres. Meld je eerst aan met de code die we je mailen (of met je passkey), en koppel daarna Google op je accountpagina.',
      googleDomain: 'Dit Google-account hoort niet bij de organisatie van deze aanmeldserver. Meld je aan met je account van de organisatie.',
      request: 'Deze aanvraag is ongeldig.',
      mail: 'De e-mail kon niet verstuurd worden. Probeer het later opnieuw.',
      linkInvalid: 'Deze aanmeldlink is al gebruikt of verlopen. Vraag een nieuwe aan.',
      enrollInvalid: 'Deze link is al gebruikt of verlopen. Open de uitnodiging opnieuw.',
      passkeyFailed: 'Aanmelden met een passkey is niet gelukt. Probeer opnieuw.',
      passkeyUnknown: 'Deze passkey hoort bij geen account (meer). Meld je op een andere manier aan.',
      passkeyExpired: 'Dat duurde te lang. Probeer opnieuw.',
      passkeyExists: 'Dit toestel heeft al een passkey voor je account.',
      passkeyAddFailed: 'De passkey kon niet toegevoegd worden. Probeer opnieuw.',
      passkeyStepUp: 'Meld je eerst aan met een van je passkeys om je passkeys te beheren.',
      signInFirst: 'Meld je eerst aan.',
    },
    mailTestSubject: 'Testmail',
    mailTestNote: (host: string) => `Dit is een testmail van ${host}: zo ziet een mail met een aanmeldcode eruit. De code hieronder opent niets; je hoeft er niets mee te doen.`,
  },
  fr: {
    signIn: 'Connexion',
    email: 'Adresse e-mail',
    name: 'Nom',
    withGoogle: 'Se connecter avec Google',
    or: 'ou',
    code: 'Code',
    deviceTitle: 'Connecter un appareil',
    deviceText: 'Saisissez le code affiché sur l’appareil.',
    next: 'Continuer',
    deviceConfirm: (client: string) => `Se connecter sur un appareil de ${client} ?`,
    deviceConfirmText: 'Ne faites ceci que pour un appareil devant vous, sur lequel vous venez de voir ce code.',
    allow: 'Autoriser',
    deny: 'Refuser',
    consentTitle: 'Autorisation',
    consentAsk: (host: string) => `Se connecter à ${host} ?`,
    consentShares: (email: string) => `Cette application recevra votre nom et votre adresse e-mail (${email}).`,
    consentText: 'Nous le demandons une fois par application. Ne continuez que si vous lui faites confiance.',
    consentContinue: 'Continuer',
    consentCancel: 'Annuler',
    deviceDone: 'L’appareil est connecté. Vous pouvez fermer cette fenêtre.',
    deviceDenied: 'Refusé. L’appareil ne sera pas connecté.',
    signedInAs: (email: string) => `Connecté en tant que ${email}.`,
    signOut: 'Se déconnecter',
    signedOut: 'Vous êtes déconnecté.',
    logoutConfirm: (host: string) => `Vous déconnecter de ${host} ?`,
    logoutConfirmText: 'Une application demande à vous déconnecter. Le voulez-vous ?',
    mailTokenReuseSubject: 'Vous avez été déconnecté d’une application',
    mailTokenReuse: (client: string, accountUrl: string) => `Une ancienne clé de connexion pour ${client} a été réutilisée. Par sécurité, vous y avez été déconnecté : reconnectez-vous simplement.\n\nCela se répète ou vous ne vous y fiez pas ? Vérifiez votre compte sur ${accountUrl}.`,
    withPasskey: 'Se connecter avec une clé d’accès',
    passkeyRefused: 'Aucune clé d’accès utilisée : annulé, ou cette fenêtre ne l’a pas permis. Réessayez, ouvrez la page dans votre navigateur ou connectez-vous avec votre adresse e-mail.',
    accountTitle: 'Votre compte',
    passkeysTitle: 'Clés d’accès',
    passkeysIntro: 'Avec une clé d’accès, vous vous connectez avec votre empreinte, votre visage ou le code de votre appareil - sans mot de passe.',
    noPasskeys: 'Aucune clé d’accès pour l’instant.',
    googleTitle: 'Google',
    googleLinkedText: 'Vous pouvez aussi vous connecter avec votre compte Google.',
    unlinkGoogle: 'Délier Google',
    linkGoogle: 'Lier Google',
    googleNotLinkedText: 'Liez votre compte Google pour vous connecter avec celui-ci.',
    googleUnlinked: 'Google est délié. Vous vous connectez toujours avec un code par e-mail ou une clé d’accès.',
    addPasskey: 'Ajouter une clé d’accès',
    passkeyAdded: 'Clé d’accès ajoutée.',
    passkeyMeta: (created: string, used: string | null) => `Ajoutée le ${created}` + (used ? ` · utilisée pour la dernière fois le ${used}` : ''),
    rename: 'Renommer',
    remove: 'Supprimer',
    passkeyName: 'Nom',
    passkeyUnsupported: 'Ce navigateur ne prend pas en charge les clés d’accès.',
    offerTitle: 'Vous connecter plus vite avec une clé d’accès ?',
    offerText: 'Connectez-vous désormais avec votre empreinte, votre visage ou le code de cet appareil - sans mot de passe. Votre façon actuelle de vous connecter continue aussi de fonctionner.',
    notNow: 'Pas maintenant',
    mailPasskeySubject: 'Nouvelle clé d’accès pour votre compte',
    mailPasskey: (name: string, accountUrl: string) => `Une clé d’accès (« ${name} ») a été ajoutée à votre compte.\n\nCe n’était pas vous ? Supprimez-la tout de suite sur ${accountUrl}.`,
    mailGoogleLinkedSubject: 'Google lié à votre compte',
    mailGoogleLinked: (accountUrl: string) => `Vous pouvez désormais aussi vous connecter avec votre compte Google à cette adresse e-mail.\n\nCe n’était pas vous ? Signalez-le tout de suite à l’administrateur de l’application à laquelle vous vous connectez, et vérifiez votre compte sur ${accountUrl}.`,
    accessTitle: "Pas d’accès",
    accessRequestButton: "Demander l’accès",
    manageIntro: "Seules les personnes ayant accès ici peuvent se connecter.",
    manageOpen: "Cette application est ouverte : tout le monde peut se connecter. La liste ci-dessous ne s’applique qu’une fois l’accès restreint.",
    requestsTitle: "Demandes",
    noRequests: "Aucune demande en attente.",
    assignedTitle: "Avec accès",
    approve: "Accepter",
    refuse: "Refuser",
    removeAccess: "Retirer",
    makeAdmin: "Rendre administrateur",
    makeMember: "Retirer administrateur",
    adminBadge: "administrateur",
    you: "vous",
    addTitle: "Ajouter quelqu’un",
    add: "Ajouter",
    manageApps: "Applications que vous gérez",
    lastUsed: (when: string) => `Utilisée pour la dernière fois le ${when}`,
    neverUsed: 'Pas encore utilisée',
    accessText: (client: string) => `Vous n’avez pas encore accès à ${client}. Demandez à l’administrateur de vous ajouter.`,
    accessRequested: (client: string) => `Votre demande pour ${client} a été envoyée. Vous recevrez un e-mail dès qu’un administrateur vous donne accès.`,
    accessGuest: (client: string) => `Un compte invité n’a pas accès à ${client}.`,
    accessAlready: (client: string) => `Vous avez déjà accès à ${client}. Retournez à l’application et reconnectez-vous.`,
    mailAccessRequestSubject: (client: string) => `Demande d’accès à ${client}`,
    mailAccessRequest: (name: string, email: string, client: string, url: string) => `${name} (${email}) demande l’accès à ${client}.\n\nAccepter ou refuser : ${url}`,
    mailAccessGrantedSubject: (client: string) => `Vous avez accès à ${client}`,
    mailAccessGranted: (client: string, url: string | null) => `Un administrateur vous a donné accès à ${client}.` + (url ? `\n\nConnectez-vous sur ${url}` : ''),
    manageTitle: (client: string) => `Accès à ${client}`,
    mailClientDisabledSubject: (client: string) => `${client} a été désactivé`,
    mailClientDisabled: (client: string, by: string, host: string) => `${by}, administrateur de ${host}, a désactivé ${client} : la connexion n’y est plus possible.\n\nEncore utilisé ? Contactez l’administrateur, il le réactivera.`,
    addressesTitle: "Adresses",
    redirectLabel: "URI de redirection - une par ligne, https",
    logoutLabel: "Adresse après déconnexion (facultatif)",
    saveUris: "Enregistrer les adresses",
    urisHint: "Où cette application peut aller après la connexion - exactement comme elle l’utilise. Les autres administrateurs reçoivent un e-mail à chaque modification.",
    urisByInstaller: "Ces adresses sont gérées par l’installation elle-même (son installateur ajoute p. ex. un domaine propre).",
    passkeyRequiredTitle: 'Connectez-vous avec votre clé d’accès',
    passkeyRequiredText: 'Cette application demande que vous vous connectiez avec une clé d’accès.',
    passkeyEnrollTitle: 'Ajoutez une clé d’accès',
    passkeyEnrollText: 'Cette application demande une clé d’accès. Ajoutez-en une maintenant : ensuite vous vous connectez avec elle, avec votre empreinte, votre visage ou le code de votre appareil.',
    passkeyLost: 'Plus de clé d’accès ? Demandez de l’aide à l’administrateur de l’application.',
    passkeyRuleTitle: 'Clé d’accès obligatoire',
    passkeyRuleText: 'Seuls ceux qui se connectent avec une clé d’accès peuvent utiliser cette application. Ceux qui n’en ont pas encore en ajoutent une à leur prochaine connexion.',
    passkeyRuleOn: 'Rendre la clé d’accès obligatoire',
    passkeyRuleOff: 'Ne plus l’imposer',
    passkeyRuleIsOn: 'Une clé d’accès est obligatoire.',
    mailPasskeyRuleSubject: (client: string) => `Règle des clés d’accès de ${client} modifiée`,
    mailPasskeyRule: (client: string, by: string, on: boolean, manage: string) => `${by} a ${on ? 'rendu une clé d’accès obligatoire' : 'désactivé la clé d’accès obligatoire'} pour ${client}.\n\nVoir sur ${manage}`,
    mailPasskeysResetSubject: 'Vos clés d’accès ont été supprimées',
    mailPasskeysReset: (accountUrl: string) => `À votre demande, un administrateur a supprimé toutes vos clés d’accès. Connectez-vous avec un code par e-mail et ajoutez une nouvelle clé d’accès sur ${accountUrl}.\n\nVous ne l’avez pas demandé ? Signalez-le tout de suite à l’administrateur.`,
    enrollTitle: 'Créez votre clé d’accès',
    enrollText: (email: string, client: string) =>
      `${client} a préparé un compte pour vous : <strong>${email}</strong>. Créez maintenant une clé d’accès : vous vous connecterez désormais avec elle, avec votre empreinte, votre visage ou le code de votre appareil. Pas de mot de passe, pas de code.`,
    enrollUnsupported: 'Ce navigateur ne prend pas en charge les clés d’accès. Ouvrez l’invitation sur un appareil qui les prend en charge (un téléphone ou un ordinateur récent), ou demandez-en une nouvelle à l’administrateur.',
    mailSignInResetSubject: 'Votre connexion a été réinitialisée',
    mailSignInReset: (client: string, accountUrl: string) =>
      `À la demande de l’administrateur de ${client}, votre connexion a été réinitialisée : vos clés d’accès et sessions précédentes ont été supprimées et une nouvelle clé d’accès a été ajoutée.\n\nCe n’était pas vous ? Signalez-le tout de suite à l’administrateur. Vos clés d’accès se trouvent sur ${accountUrl}.`,
    sessionsTitle: 'Où vous êtes connecté',
    sessionsIntro: 'Sur ce site. Après 7 jours sans activité, vous êtes déconnecté ; après 14 jours de toute façon.',
    thisBrowser: 'ce navigateur',
    sessionMeta: (since: string, seen: string | null, how: string | null) => [`Depuis ${since}`, seen && `dernière fois ${seen}`, how].filter(Boolean).join(' · '),
    unknownBrowser: 'Navigateur inconnu',
    amrLabel: { otp: 'avec un code par e-mail', fed: 'avec Google', passkey: 'avec une clé d’accès', link: 'avec un lien unique' } as Record<string, string>,
    endSession: 'Déconnecter',
    endEverywhere: 'Me déconnecter partout',
    endEverywhereText: 'Vous déconnecte de tous les autres navigateurs et de chaque application : vous vous y reconnectez.',
    endedEverywhere: 'Vous êtes déconnecté partout, sauf ici.',
    mailUrisSubject: (client: string) => `Adresses de ${client} modifiées`,
    mailUris: (client: string, by: string, uris: string[], url: string) => `${by} a modifié les adresses où ${client} peut aller après la connexion :\n\n${uris.join('\n')}\n\nCe n’était pas voulu ? Vérifiez sur ${url}`,
    notAdminAs: (email: string, client: string) => `Vous êtes connecté en tant que ${email}, et ce compte ne gère pas ${client}. Vous avez reçu un e-mail avec une demande ? Connectez-vous avec l’adresse sur laquelle vous l’avez reçu.`,
    switchAccount: "Se connecter avec un autre compte",
    accessDone: { approved: "Accepté. La personne reçoit un e-mail.", refused: "Demande refusée.", removed: "Retiré.", role: "Modifié.", added: "Ajouté.", none: "Rien n’a changé.", uris: "Adresses enregistrées.", passkeyOn: "Une clé d’accès est désormais obligatoire.", passkeyOff: "Une clé d’accès n’est plus obligatoire." },
    securityKey: 'Clé de sécurité',
    phone: 'Téléphone',
    kindSecurityKey: (how: string) => `Clé de sécurité${how ? ` · ${how}` : ''}`,
    kindSynced: 'Synchronisée entre vos appareils',
    kindDevice: 'Uniquement sur l’appareil où elle a été créée',
    continueEmail: 'Continuer avec l’e-mail',
    signInHint: 'Nous vous envoyons un code par e-mail. Pas encore de compte ? Ce code en crée un tout de suite.',
    codeTitle: 'Consultez votre boîte mail',
    codeText: (email: string) => `Nous avons envoyé un code à 6 chiffres à ${email}. Saisissez-le ici, ou cliquez sur le lien dans l’e-mail.`,
    otherAddress: 'Autre adresse e-mail',
    nameTitle: 'Bienvenue',
    nameText: (email: string) => `Il n’y a pas encore de compte pour ${email}. Comment vous appelez-vous ?`,
    linkText: (email: string) => `Se connecter en tant que ${email} ?`,
    linkOtherDevice: 'Vous ouvrez ce lien sur un autre appareil ou dans un autre navigateur que celui où vous avez demandé le code. Saisissez-y le code de l’e-mail, ou connectez-vous ici.',
    signInHere: 'Se connecter ici',
    mailCodeSubject: 'Votre code de connexion',
    mailCode: (code: string, link: string) => `Votre code pour vous connecter : ${code}\n\nOu connectez-vous avec ce lien : ${link}\n\nLe code et le lien sont valables 15 minutes. Vous n’avez rien demandé ? Ignorez cet e-mail.`,
    notAdminTool: (email: string) => `Vous êtes connecté en tant que ${email}, et cette adresse ne gère pas ce serveur de connexion (ADMIN_EMAILS). Une autre adresse ? Déconnectez-vous sur /account et connectez-vous avec celle-là.`,
    errors: {
      botCheck: 'Nous n’avons pas pu vérifier que vous n’êtes pas un robot. Réessayez.',
      urisInvalid: "Indiquez 1 à 10 adresses https, une par ligne, sans #.",
      notAdmin: "Vous ne gérez pas cette application.",
      lastAdmin: "Il doit rester au moins un administrateur.",
      tooMany: 'Trop de tentatives. Réessayez dans un quart d’heure.',
      emailInvalid: 'Saisissez une adresse e-mail valable.',
      nameMissing: 'Saisissez votre nom.',
      codeInvalid: 'Ce code est incorrect ou expiré.',
      codeTooMany: 'Trop de codes erronés pour cette adresse. Réessayez dans une heure, ou connectez-vous avec votre clé d’accès.',
      deviceCode: 'Ce code est incorrect ou expiré. Vérifiez l’appareil.',
      google: 'La connexion avec Google a échoué.',
      googleUnverified: 'Ce compte Google n’a pas d’adresse e-mail confirmée.',
      googleLinkFirst: 'Un compte existe déjà avec cette adresse e-mail. Connectez-vous d’abord avec le code que nous vous envoyons (ou avec votre clé d’accès), puis liez Google sur la page de votre compte.',
      googleDomain: 'Ce compte Google n’appartient pas à l’organisation de ce serveur de connexion. Connectez-vous avec le compte de l’organisation.',
      request: 'Cette demande n’est pas valable.',
      mail: 'L’e-mail n’a pas pu être envoyé. Réessayez plus tard.',
      linkInvalid: 'Ce lien de connexion a déjà été utilisé ou a expiré. Demandez-en un nouveau.',
      enrollInvalid: 'Ce lien a déjà été utilisé ou a expiré. Rouvrez l’invitation.',
      passkeyFailed: 'La connexion avec une clé d’accès a échoué. Réessayez.',
      passkeyUnknown: 'Cette clé d’accès n’appartient (plus) à aucun compte. Connectez-vous autrement.',
      passkeyExpired: 'C’était trop long. Réessayez.',
      passkeyExists: 'Cet appareil a déjà une clé d’accès pour votre compte.',
      passkeyAddFailed: 'La clé d’accès n’a pas pu être ajoutée. Réessayez.',
      passkeyStepUp: 'Connectez-vous d’abord avec une de vos clés d’accès pour gérer vos clés d’accès.',
      signInFirst: 'Connectez-vous d’abord.',
    },
    mailTestSubject: 'E-mail de test',
    mailTestNote: (host: string) => `Ceci est un e-mail de test de ${host} : voici à quoi ressemble un e-mail avec un code de connexion. Le code ci-dessous n’ouvre rien ; vous n’avez rien à faire.`,
  },
  en: {
    signIn: 'Sign in',
    email: 'Email address',
    name: 'Name',
    withGoogle: 'Sign in with Google',
    or: 'or',
    code: 'Code',
    deviceTitle: 'Connect a device',
    deviceText: 'Enter the code shown on the device.',
    next: 'Continue',
    deviceConfirm: (client: string) => `Sign in on a device of ${client}?`,
    deviceConfirmText: 'Only do this for a device in front of you, on which you just saw this code.',
    allow: 'Allow',
    deny: 'Deny',
    consentTitle: 'Consent',
    consentAsk: (host: string) => `Sign in to ${host}?`,
    consentShares: (email: string) => `This app then gets your name and your email address (${email}).`,
    consentText: 'We ask this once per app. Only continue if you trust it.',
    consentContinue: 'Continue',
    consentCancel: 'Cancel',
    deviceDone: 'The device is signed in. You can close this window.',
    deviceDenied: 'Denied. The device will not be signed in.',
    signedInAs: (email: string) => `Signed in as ${email}.`,
    signOut: 'Sign out',
    signedOut: 'You are signed out.',
    logoutConfirm: (host: string) => `Sign out of ${host}?`,
    logoutConfirmText: 'An application asks to sign you out. Do you want that?',
    mailTokenReuseSubject: 'You were signed out of an application',
    mailTokenReuse: (client: string, accountUrl: string) => `An old sign-in key for ${client} was used again, so you were signed out there to be safe: just sign in again.\n\nDoes this keep happening, or don’t you trust it? Check your account at ${accountUrl}.`,
    withPasskey: 'Sign in with a passkey',
    passkeyRefused: 'No passkey was used: cancelled, or this window did not allow it. Try again, open the page in your browser or sign in with your email address.',
    accountTitle: 'Your account',
    passkeysTitle: 'Passkeys',
    passkeysIntro: 'With a passkey you sign in with your fingerprint, your face or your device’s PIN - no password.',
    noPasskeys: 'No passkeys yet.',
    googleTitle: 'Google',
    googleLinkedText: 'You can also sign in with your Google account.',
    unlinkGoogle: 'Unlink Google',
    linkGoogle: 'Link Google',
    googleNotLinkedText: 'Link your Google account to sign in with it.',
    googleUnlinked: 'Google is unlinked. You still sign in with a code by email or a passkey.',
    addPasskey: 'Add a passkey',
    passkeyAdded: 'Passkey added.',
    passkeyMeta: (created: string, used: string | null) => `Added on ${created}` + (used ? ` · last used on ${used}` : ''),
    rename: 'Rename',
    remove: 'Remove',
    passkeyName: 'Name',
    passkeyUnsupported: 'This browser doesn’t support passkeys.',
    offerTitle: 'Sign in faster with a passkey?',
    offerText: 'From now on, sign in with your fingerprint, your face or this device’s PIN - no password. The way you sign in today keeps working too.',
    notNow: 'Not now',
    mailPasskeySubject: 'New passkey for your account',
    mailPasskey: (name: string, accountUrl: string) => `A passkey ("${name}") was added to your account.\n\nWasn't you? Remove it straight away at ${accountUrl}.`,
    mailGoogleLinkedSubject: 'Google linked to your account',
    mailGoogleLinked: (accountUrl: string) => `From now on you can also sign in with your Google account for this email address.\n\nWasn't you? Tell the administrator of the application you sign in to straight away, and check your account at ${accountUrl}.`,
    accessTitle: "No access",
    accessRequestButton: "Request access",
    manageIntro: "Only the people with access listed here can sign in.",
    manageOpen: "This application is open: anyone can sign in. The list below only applies once it is restricted.",
    requestsTitle: "Requests",
    noRequests: "No open requests.",
    assignedTitle: "With access",
    approve: "Approve",
    refuse: "Refuse",
    removeAccess: "Remove",
    makeAdmin: "Make admin",
    makeMember: "No longer admin",
    adminBadge: "admin",
    you: "you",
    addTitle: "Add someone",
    add: "Add",
    manageApps: "Applications you manage",
    lastUsed: (when: string) => `Last used on ${when}`,
    neverUsed: 'Not used yet',
    accessText: (client: string) => `You don't have access to ${client} yet. Ask its administrator to add you.`,
    accessRequested: (client: string) => `Your request for ${client} was sent. You'll get an email as soon as an administrator gives you access.`,
    accessGuest: (client: string) => `A guest account has no access to ${client}.`,
    accessAlready: (client: string) => `You already have access to ${client}. Go back to the application and sign in again.`,
    mailAccessRequestSubject: (client: string) => `Access request for ${client}`,
    mailAccessRequest: (name: string, email: string, client: string, url: string) => `${name} (${email}) asks for access to ${client}.\n\nApprove or refuse: ${url}`,
    mailAccessGrantedSubject: (client: string) => `You have access to ${client}`,
    mailAccessGranted: (client: string, url: string | null) => `An administrator gave you access to ${client}.` + (url ? `\n\nSign in at ${url}` : ''),
    manageTitle: (client: string) => `Access to ${client}`,
    mailClientDisabledSubject: (client: string) => `${client} was disabled`,
    mailClientDisabled: (client: string, by: string, host: string) => `${by}, the administrator of ${host}, disabled ${client}: signing in there is no longer possible.\n\nStill in use? Contact the administrator and it will be switched back on.`,
    addressesTitle: "Addresses",
    redirectLabel: "Redirect URIs - one per line, https",
    logoutLabel: "Address after signing out (optional)",
    saveUris: "Save addresses",
    urisHint: "Where this application may go after signing in - exactly as it uses them. The other admins get an email on every change.",
    urisByInstaller: "The installation manages these addresses itself (its installer adds e.g. a custom domain).",
    passkeyRequiredTitle: 'Sign in with your passkey',
    passkeyRequiredText: 'This application asks you to sign in with a passkey.',
    passkeyEnrollTitle: 'Add a passkey',
    passkeyEnrollText: 'This application asks for a passkey. Add one now: from then on you sign in with it, using your fingerprint, your face or your device’s PIN.',
    passkeyLost: 'No passkey any more? Ask the application’s administrator for help.',
    passkeyRuleTitle: 'Passkey required',
    passkeyRuleText: 'Only people who sign in with a passkey can use this application. Whoever has none yet adds one at their next sign-in.',
    passkeyRuleOn: 'Require a passkey',
    passkeyRuleOff: 'Stop requiring it',
    passkeyRuleIsOn: 'A passkey is required.',
    mailPasskeyRuleSubject: (client: string) => `Passkey rule of ${client} changed`,
    mailPasskeyRule: (client: string, by: string, on: boolean, manage: string) => `${by} ${on ? 'made a passkey required' : 'stopped requiring a passkey'} for ${client}.\n\nSee it at ${manage}`,
    mailPasskeysResetSubject: 'Your passkeys were removed',
    mailPasskeysReset: (accountUrl: string) => `At your request, an administrator removed all your passkeys. Sign in with a code by e-mail and add a new passkey at ${accountUrl}.\n\nDidn’t ask for this? Tell the administrator right away.`,
    enrollTitle: 'Create your passkey',
    enrollText: (email: string, client: string) =>
      `${client} has set up an account for you: <strong>${email}</strong>. Create a passkey now: from then on you sign in with it, using your fingerprint, your face or your device’s PIN. No password, no code.`,
    enrollUnsupported: 'This browser doesn’t support passkeys. Open the invitation on a device that does (a recent phone or computer), or ask the administrator for a new one.',
    mailSignInResetSubject: 'Your sign-in was reset',
    mailSignInReset: (client: string, accountUrl: string) =>
      `At the request of the administrator of ${client}, your sign-in was reset: your previous passkeys and sessions were removed and a new passkey was added.\n\nWasn’t you? Tell the administrator right away. Your passkeys are at ${accountUrl}.`,
    sessionsTitle: 'Where you are signed in',
    sessionsIntro: 'On this site. After 7 days without use you are signed out; after 14 days in any case.',
    thisBrowser: 'this browser',
    sessionMeta: (since: string, seen: string | null, how: string | null) => [`Since ${since}`, seen && `last ${seen}`, how].filter(Boolean).join(' · '),
    unknownBrowser: 'Unknown browser',
    amrLabel: { otp: 'with a code by e-mail', fed: 'with Google', passkey: 'with a passkey', link: 'with a one-time link' } as Record<string, string>,
    endSession: 'Sign out',
    endEverywhere: 'Sign out everywhere',
    endEverywhereText: 'Signs you out of every other browser and of every application: you sign in there again.',
    endedEverywhere: 'You are signed out everywhere except here.',
    mailUrisSubject: (client: string) => `Addresses of ${client} changed`,
    mailUris: (client: string, by: string, uris: string[], url: string) => `${by} changed where ${client} may go after signing in:\n\n${uris.join('\n')}\n\nNot intended? Check it at ${url}`,
    notAdminAs: (email: string, client: string) => `You're signed in as ${email}, and that account doesn't manage ${client}. Got an email with a request? Sign in with the address it was sent to.`,
    switchAccount: "Sign in with another account",
    accessDone: { approved: "Approved. They get an email.", refused: "Request refused.", removed: "Removed.", role: "Changed.", added: "Added.", none: "Nothing changed.", uris: "Addresses saved.", passkeyOn: "A passkey is now required.", passkeyOff: "A passkey is no longer required." },
    securityKey: 'Security key',
    phone: 'Phone',
    kindSecurityKey: (how: string) => `Security key${how ? ` · ${how}` : ''}`,
    kindSynced: 'Synced across your devices',
    kindDevice: 'Only on the device it was made on',
    continueEmail: 'Continue with email',
    signInHint: 'We email you a code. No account yet? That code creates one straight away.',
    codeTitle: 'Check your mailbox',
    codeText: (email: string) => `We sent a 6-digit code to ${email}. Enter it here, or click the link in the email.`,
    otherAddress: 'Another email address',
    nameTitle: 'Welcome',
    nameText: (email: string) => `There’s no account for ${email} yet. What’s your name?`,
    linkText: (email: string) => `Sign in as ${email}?`,
    linkOtherDevice: 'You’re opening this link on another device or in another browser than where you asked for the code. Enter the code from the email there, or sign in here.',
    signInHere: 'Sign in here',
    mailCodeSubject: 'Your sign-in code',
    mailCode: (code: string, link: string) => `Your code to sign in: ${code}\n\nOr sign in with this link: ${link}\n\nThe code and the link are valid for 15 minutes. Didn’t ask for this? Then ignore this email.`,
    notAdminTool: (email: string) => `You're signed in as ${email}, and that address doesn't manage this sign-in server (ADMIN_EMAILS). Another address? Sign out on /account and sign in with that one.`,
    errors: {
      botCheck: 'We couldn’t check that you’re not a robot. Please try again.',
      urisInvalid: "Give 1 to 10 https addresses, one per line, without #.",
      notAdmin: "You don't manage this application.",
      lastAdmin: "At least one admin has to remain.",
      tooMany: 'Too many attempts. Try again in a quarter of an hour.',
      emailInvalid: 'Enter a valid email address.',
      nameMissing: 'Enter your name.',
      codeInvalid: 'This code is incorrect or has expired.',
      codeTooMany: 'Too many wrong codes for this address. Try again in an hour, or sign in with your passkey.',
      deviceCode: 'This code is incorrect or has expired. Check the device again.',
      google: 'Signing in with Google failed.',
      googleUnverified: 'This Google account has no confirmed email address.',
      googleLinkFirst: 'An account with this email address already exists. First sign in with the code we email you (or with your passkey), then link Google on your account page.',
      googleDomain: "This Google account doesn't belong to this sign-in server's organisation. Sign in with your organisation's account.",
      request: 'This request is not valid.',
      mail: 'The email could not be sent. Try again later.',
      linkInvalid: 'This sign-in link has already been used or has expired. Ask for a new one.',
      enrollInvalid: 'This link has already been used or has expired. Open the invitation again.',
      passkeyFailed: 'Signing in with a passkey failed. Try again.',
      passkeyUnknown: 'This passkey doesn’t belong to an account (any more). Sign in another way.',
      passkeyExpired: 'That took too long. Try again.',
      passkeyExists: 'This device already has a passkey for your account.',
      passkeyAddFailed: 'The passkey could not be added. Try again.',
      passkeyStepUp: 'Sign in with one of your passkeys first to manage your passkeys.',
      signInFirst: 'Sign in first.',
    },
    mailTestSubject: 'Test mail',
    mailTestNote: (host: string) => `This is a test mail from ${host}: this is what an e-mail with a sign-in code looks like. The code below opens nothing; there is nothing you need to do.`,
  },
} satisfies Record<Lang, unknown>;

export type Texts = (typeof T)['nl'];
export type ErrorKey = keyof Texts['errors'];

export function language(request: Request): Lang {
  for (const part of (request.headers.get('Accept-Language') || '').split(',')) {
    const base = part.trim().split(';')[0].split('-')[0].toLowerCase();
    if (base === 'nl' || base === 'fr' || base === 'en') return base;
  }
  return 'nl';
}

export function texts(request: Request): Texts {
  return T[language(request)] as Texts;
}

// The name at the top of every page and in its title: PRODUCT_NAME when the
// instance sets one (index.ts names it per request), else the host - as before.
const brands = new WeakMap<Request, string>();
export function setBrand(request: Request, name: string | null): void {
  if (name) brands.set(request, name);
}
const brandOf = (request: Request) => brands.get(request) ?? new URL(request.url).host;

export function esc(value: string): string {
  return value.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

const STYLE = `
:root{--bg:#fafafa;--card:#fff;--fg:#0a0a0a;--muted:#737373;--border:#e5e5e5;--primary:#0a0a0a;--on-primary:#fff;--danger:#b91c1c}
@media (prefers-color-scheme:dark){:root{--bg:#0a0a0a;--card:#171717;--fg:#fafafa;--muted:#a3a3a3;--border:#262626;--primary:#fafafa;--on-primary:#0a0a0a;--danger:#f87171}}
*{box-sizing:border-box}body{margin:0;min-height:100svh;display:flex;align-items:center;justify-content:center;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;padding:24px}
main{width:100%;max-width:380px;background:var(--card);border:1px solid var(--border);border-radius:16px;padding:28px}
main.wide{max-width:720px}main.wide ul.keys li{display:flex;flex-wrap:wrap;align-items:center;gap:4px 12px}main.wide ul.keys li>div:first-child{flex:1 1 220px;min-width:0}main.wide ul.keys li form{margin-top:0}main.wide form button[type=submit]:only-of-type,main.wide>button,main.wide>a.button{width:auto;display:inline-flex;padding:0 20px}main.wide ul.keys li.stack{display:block}main.wide ul.keys li.stack form{margin-top:8px}main.wide ul.keys li.stack input{flex:1 1 200px}textarea.uris{white-space:pre;overflow-x:auto}
.brand{font-weight:700;letter-spacing:-.02em;margin-bottom:18px}h1{font-size:22px;letter-spacing:-.02em;margin:0 0 6px}p{margin:0 0 14px;color:var(--muted)}
label{display:block;font-size:13px;font-weight:600;margin:14px 0 6px}input{width:100%;height:42px;border:1px solid var(--border);border-radius:10px;background:transparent;color:var(--fg);padding:0 12px;font:inherit}
input.code{letter-spacing:.3em;text-align:center;font-size:20px;font-family:ui-monospace,monospace;text-transform:uppercase}
button,.button{display:flex;align-items:center;justify-content:center;width:100%;height:44px;margin-top:18px;border-radius:10px;border:1px solid var(--primary);background:var(--primary);color:var(--on-primary);font:600 15px system-ui,sans-serif;text-decoration:none;cursor:pointer}
button:disabled{opacity:.6;cursor:default}.secondary{background:transparent;color:var(--fg);border-color:var(--border)}.row{display:flex;gap:10px}.row>*{flex:1}
.error{color:var(--danger);font-size:14px;margin:12px 0 0}.hint{font-size:12.5px;margin:6px 0 0}.links{margin-top:18px;font-size:13.5px;display:flex;flex-direction:column;gap:6px}
a{color:var(--fg)}.or{text-align:center;color:var(--muted);font-size:13px;margin:16px 0 0}
.cf-turnstile{margin-top:12px}.ok{color:var(--fg);font-size:14px}h2{font-size:16px;margin:22px 0 6px}ul.keys{list-style:none;padding:0;margin:8px 0 0;display:grid;gap:10px}
ul.keys li{border:1px solid var(--border);border-radius:10px;padding:10px 12px}.key-name{font-weight:600}.key-meta{font-size:12.5px;color:var(--muted)}
ul.keys form{display:flex;flex-wrap:wrap;gap:8px;margin-top:8px}ul.keys input{height:36px;flex:1 1 100%}
textarea{width:100%;border:1px solid var(--border);border-radius:10px;background:transparent;color:var(--fg);padding:8px 12px;font:13px/1.5 ui-monospace,monospace;resize:vertical}code{font:12.5px ui-monospace,monospace;word-break:break-all}ul.keys button{width:auto;height:36px;margin:0;padding:0 12px;font-size:13.5px}
[hidden]{display:none!important}`;

// The kabouter icon in every browser (public/, served as static assets).
export const ICONS = '<link rel="icon" href="/favicon.ico" sizes="16x16 32x32 48x48"><link rel="icon" type="image/svg+xml" href="/favicon.svg"><link rel="icon" type="image/png" sizes="96x96" href="/icons/icon-96.png"><link rel="apple-touch-icon" href="/icons/icon-180.png"><link rel="manifest" href="/site.webmanifest">';

// `wide`: a page to manage something (a client's access), not a sign-in form.
// `turnstile`: the page shows Cloudflare's bot check (turnstile.ts) - its
// script and frame come from challenges.cloudflare.com, allowed for this page only.
export function page(request: Request, title: string, body: string, status = 200, headers: Record<string, string> = {}, opts: { passkeys?: boolean; wide?: boolean; turnstile?: boolean } = {}): Response {
  const script = (opts.passkeys ? '<script src="/passkey.js" defer></script>' : '') + (opts.turnstile ? `<script src="${TURNSTILE_SCRIPT}" async defer></script>` : '');
  const challenge = opts.turnstile ? ` ${TURNSTILE_ORIGIN}` : '';
  const html = `<!doctype html><html lang="${language(request)}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex"><title>${esc(title)} · ${esc(brandOf(request))}</title>${ICONS}<style>${STYLE}</style>${script}</head>
<body><main${opts.wide ? ' class="wide"' : ''}><div class="brand">${esc(brandOf(request))}</div>${body}</main></body></html>`;
  return new Response(html, {
    status,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
      'Content-Security-Policy': `default-src 'none'; script-src 'self'${challenge}; connect-src 'self'${challenge}; img-src 'self'; manifest-src 'self'; style-src 'unsafe-inline'; form-action 'self' https:; frame-ancestors 'none'; base-uri 'none'${challenge ? `; frame-src${challenge}` : ''}`,
      'X-Frame-Options': 'DENY',
      // Not no-referrer: that makes browsers send `Origin: null` on our own
      // form posts. same-origin still leaks nothing to other sites (Google).
      'Referrer-Policy': 'same-origin',
      // Nothing here needs the camera, microphone or location; passkeys
      // (publickey-credentials-*) stay allowed.
      'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
      // No other site's window keeps a handle on a sign-in page, and no other
      // site may load it as a resource. No COEP: Turnstile's frame is cross-origin.
      'Cross-Origin-Opener-Policy': 'same-origin',
      'Cross-Origin-Resource-Policy': 'same-origin',
      ...headers,
    },
  });
}

const hidden = (name: string, value: string) => `<input type="hidden" name="${name}" value="${esc(value)}">`;
const error = (t: Texts, key?: ErrorKey | null) => (key ? `<p class="error" role="alert">${esc(t.errors[key])}</p>` : '');

// Sign in without a password: an e-mail address (a mailed code follows), a
// passkey (the browser also offers it in the e-mail field) or Google. An
// address without an account gets one after its code (namePage).
export function loginPage(request: Request, opts: { continueTo: string; email?: string; error?: ErrorKey | null; google: boolean; turnstile?: string | null }, status = 200) {
  const t = texts(request);
  const q = `?continue=${encodeURIComponent(opts.continueTo)}`;
  return page(
    request,
    t.signIn,
    // A passkey and Google first, the e-mail field last: the browser's autofill
    // (which offers the passkeys too) opens below the field and would cover
    // whatever comes after it. The passkey button stays for browsers without
    // that autofill, security keys and a passkey on another phone. Turnstile
    // checks only on Continue (the autofill is closed by then) and shows
    // itself, below the button, only when it wants a click (/passkey.js).
    `<h1>${t.signIn}</h1>
<div data-passkey-box hidden><button type="button" class="secondary" data-passkey-login data-continue="${esc(opts.continueTo)}" data-refused="${esc(t.passkeyRefused)}">${t.withPasskey}</button>${opts.google ? '' : `<p class="or">${t.or}</p>`}</div>
<p class="error" role="alert" data-passkey-error hidden></p>
${opts.google ? `<a class="button secondary" href="/google${q}">${t.withGoogle}</a><p class="or">${t.or}</p>` : ''}
<form method="post" action="/login">${hidden('continue', opts.continueTo)}
<label for="email">${t.email}</label><input id="email" name="email" type="email" autocomplete="username webauthn" required value="${esc(opts.email ?? '')}">
<p class="hint">${t.signInHint}</p>
${error(t, opts.error)}<button type="submit">${t.continueEmail}</button>
${opts.turnstile ? `<div class="cf-turnstile" data-sitekey="${esc(opts.turnstile)}" data-action="login" data-theme="auto" data-size="flexible" data-execution="execute" data-appearance="interaction-only" data-callback="arcanumTurnstileDone" data-error-callback="arcanumTurnstileFailed"></div>` : ''}</form>`,
    status,
    {},
    { passkeys: true, turnstile: !!opts.turnstile }
  );
}

export function codePage(request: Request, opts: { id: string; email: string; continueTo: string; error?: ErrorKey | null }, status = 200) {
  const t = texts(request);
  return page(
    request,
    t.codeTitle,
    `<h1>${t.codeTitle}</h1><p>${esc(t.codeText(opts.email))}</p>
<form method="post" action="/login/code">${hidden('id', opts.id)}
<label for="code">${t.code}</label><input id="code" class="code" name="code" inputmode="numeric" autocomplete="one-time-code" required maxlength="6" autofocus>
${error(t, opts.error)}<button type="submit">${t.signIn}</button></form>
<div class="links"><a href="/login?continue=${encodeURIComponent(opts.continueTo)}">${t.otherAddress}</a></div>`,
    status
  );
}

// A new address, proven by its code: one question, then the account exists.
export function namePage(request: Request, opts: { id: string; finish: string; email: string; error?: ErrorKey | null }, status = 200) {
  const t = texts(request);
  return page(
    request,
    t.nameTitle,
    `<h1>${t.nameTitle}</h1><p>${esc(t.nameText(opts.email))}</p>
<form method="post" action="/login/name">${hidden('id', opts.id)}${hidden('finish', opts.finish)}
<label for="name">${t.name}</label><input id="name" name="name" autocomplete="name" required maxlength="100" autofocus>
${error(t, opts.error)}<button type="submit">${t.signIn}</button></form>`,
    status
  );
}

// The link in the mail: a button, never signing in on the GET itself (mail
// scanners open links). In another browser than the one that asked: say so.
export function linkPage(request: Request, opts: { id: string; token: string; email: string; sameBrowser: boolean }) {
  const t = texts(request);
  return page(
    request,
    t.signIn,
    `<h1>${esc(t.linkText(opts.email))}</h1>${opts.sameBrowser ? '' : `<p>${t.linkOtherDevice}</p>`}
<form method="post" action="/login/link">${hidden('id', opts.id)}${hidden('t', opts.token)}
<button type="submit"${opts.sameBrowser ? '' : ' class="secondary"'}>${opts.sameBrowser ? t.signIn : t.signInHere}</button></form>`
  );
}

export function deviceCodePage(request: Request, opts: { userCode?: string; error?: ErrorKey | null }, status = 200) {
  const t = texts(request);
  return page(
    request,
    t.deviceTitle,
    `<h1>${t.deviceTitle}</h1><p>${t.deviceText}</p>
<form method="post" action="/device">
<label for="user_code">${t.code}</label><input id="user_code" class="code" name="user_code" required autocomplete="off" value="${esc(opts.userCode ?? '')}">
${error(t, opts.error)}<button type="submit">${t.next}</button></form>`,
    status
  );
}

export function deviceConfirmPage(request: Request, opts: { userCode: string; clientName: string; email: string; consentHost?: string | null }) {
  const t = texts(request);
  // A client someone else runs, not agreed to yet: allowing also shares name and address (oidc.ts consent).
  const consent = opts.consentHost != null ? `<p style="color:var(--fg)">${esc(t.consentShares(opts.email))}</p><p class="hint">${t.consentText}</p>` : '';
  return page(
    request,
    t.deviceTitle,
    `<h1>${esc(t.deviceConfirm(opts.clientName))}</h1><p>${t.deviceConfirmText}</p>${consent}<p>${esc(t.signedInAs(opts.email))}</p>
<p style="font-family:ui-monospace,monospace;font-size:22px;letter-spacing:.2em;color:var(--fg);text-align:center">${esc(opts.userCode)}</p>
<form method="post" action="/device/confirm" class="row">${hidden('user_code', opts.userCode)}
<button type="submit" name="decision" value="deny" class="secondary">${t.deny}</button><button type="submit" name="decision" value="allow">${t.allow}</button></form>`
  );
}

// The first time a client someone else runs asks for a person (oidc.ts):
// who asks, where they'll be sent, as whom. Continue or cancel, both back
// through /authorize/consent (same origin only).
export function consentPage(request: Request, opts: { clientName: string; host: string; email: string; continueTo: string }) {
  const t = texts(request);
  return page(
    request,
    t.consentTitle,
    // One question, the address people know the app by; what it gets, with whose address; then the buttons. The note last, small.
    `<h1>${esc(t.consentAsk(opts.host))}</h1><p style="color:var(--fg)">${esc(t.consentShares(opts.email))}</p>
<form method="post" action="/authorize/consent" class="row">${hidden('continue', opts.continueTo)}
<button type="submit" name="decision" value="deny" class="secondary">${t.consentCancel}</button><button type="submit" name="decision" value="allow">${t.consentContinue}</button></form>
<p class="hint" style="margin-top:16px">${t.consentText}</p>`
  );
}

export function messagePage(request: Request, message: string, status = 200, headers: Record<string, string> = {}) {
  return page(request, brandOf(request), `<p style="color:var(--fg)">${esc(message)}</p>`, status, headers);
}

export interface PasskeyItem {
  id: string;
  name: string;
  created_at: string;
  last_used_at: string | null;
  // How it connects: a USB/NFC/Bluetooth key, synced (iCloud, Google …), or this device only.
  kind: 'securityKey' | 'synced' | 'device';
  transports: string[];
}

const LOCALES: Record<Lang, string> = { nl: 'nl-BE', fr: 'fr-BE', en: 'en-GB' };
// Date and time as people here read it (Belgian time, whatever the server's).
const when = (request: Request, iso: string) =>
  new Date(iso).toLocaleString(LOCALES[language(request)], { dateStyle: 'long', timeStyle: 'short', timeZone: 'Europe/Brussels' });
const kindOf = (t: Texts, k: PasskeyItem) =>
  k.kind === 'securityKey' ? t.kindSecurityKey(k.transports.map((x) => x.toUpperCase().replace('BLE', 'Bluetooth')).join(', ')) : k.kind === 'synced' ? t.kindSynced : t.kindDevice;

// The add-a-passkey button: shown by /passkey.js only where the browser can.
// `endpoints`: where the script asks the options and sends the passkey (an enrollment's own, enroll.ts).
const addPasskeyButton = (t: Texts, continueTo: string, skipTo?: string, endpoints?: { options: string; register: string; label: string }) =>
  `<button type="button" data-passkey-register data-continue="${esc(continueTo)}" data-exists="${esc(t.errors.passkeyExists)}"${skipTo ? ` data-skip="${esc(skipTo)}"` : ''}${
    endpoints ? ` data-options="${esc(endpoints.options)}" data-register="${esc(endpoints.register)}"` : ''
  } hidden>${endpoints ? esc(endpoints.label) : t.addPasskey}</button>
<p class="error" role="alert" data-passkey-error hidden></p>`;

export interface SessionItem {
  // sessions.id_hash: names it in the sign-out form (a hash, not the cookie).
  id: string;
  created_at: string;
  last_seen_at: string | null;
  user_agent: string | null;
  amr: string | null;
  current: boolean;
}

// "Safari on macOS" from a User-Agent, roughly - enough to tell one's own
// browsers apart. Sessions from before 2026-10-24 didn't keep it.
function browserOf(t: Texts, ua: string | null): string {
  if (!ua) return t.unknownBrowser;
  const browser = /Edg\//.test(ua) ? 'Edge' : /Firefox\//.test(ua) ? 'Firefox' : /Chrome\//.test(ua) ? 'Chrome' : /Safari\//.test(ua) ? 'Safari' : 'Browser';
  const os = /iPhone|iPad/.test(ua) ? 'iOS' : /Android/.test(ua) ? 'Android' : /Mac OS X/.test(ua) ? 'macOS' : /Windows/.test(ua) ? 'Windows' : /Linux/.test(ua) ? 'Linux' : '';
  return os ? `${browser} · ${os}` : browser;
}

export function accountPage(request: Request, opts: { email: string; passkeys: PasskeyItem[]; google: boolean; googleAvailable?: boolean; managed: { id: string; name: string; hosts: string[]; lastUsedAt: string | null }[]; sessions?: SessionItem[]; added?: boolean; googleUnlinked?: boolean; endedEverywhere?: boolean; error?: ErrorKey | null; reduced?: boolean }, status = 200) {
  const t = texts(request);
  const sessionItems = (opts.sessions ?? [])
    .map(
      (x) => `<li class="stack" data-testid="session"><div><div class="key-name">${esc(browserOf(t, x.user_agent))}${x.current ? ` (${t.thisBrowser})` : ''}</div><div class="key-meta">${esc(
        // Only what's known: a session from before 2026-10-24 has no "last" or "how".
        t.sessionMeta(when(request, x.created_at), x.last_seen_at && x.last_seen_at !== x.created_at ? when(request, x.last_seen_at) : null, (x.amr && t.amrLabel[x.amr]) || null)
      )}</div></div>${x.current ? '' : `<form method="post" action="/account/sessions">${hidden('id', x.id)}<button type="submit" name="action" value="end" class="secondary">${t.endSession}</button></form>`}</li>`
    )
    .join('');
  const items = opts.passkeys
    .map(
      (k) => `<li class="stack"><div><div class="key-name">${esc(k.name)}</div><div class="key-meta">${esc(kindOf(t, k))}</div><div class="key-meta">${esc(t.passkeyMeta(when(request, k.created_at), k.last_used_at ? when(request, k.last_used_at) : null))}</div></div>
<form method="post" action="/account/passkeys">${hidden('id', k.id)}<input name="name" aria-label="${t.passkeyName}" maxlength="60" required value="${esc(k.name)}"><button type="submit" name="action" value="rename" class="secondary">${t.rename}</button><button type="submit" name="action" value="delete" class="secondary">${t.remove}</button></form></li>`
    )
    .join('');
  return page(
    request,
    t.accountTitle,
    `<h1>${t.accountTitle}</h1><p>${esc(t.signedInAs(opts.email))}</p>
${
      // Only Google (SIGN_IN=google): who you are and where you're signed in, nothing else.
      opts.reduced
        ? error(t, opts.error)
        : `<h2>${t.passkeysTitle}</h2><p>${t.passkeysIntro}</p>
${opts.added ? `<p class="ok" role="status">${t.passkeyAdded}</p>` : ''}${error(t, opts.error)}
${items ? `<ul class="keys">${items}</ul>` : `<p>${t.noPasskeys}</p>`}
${addPasskeyButton(t, '/account?passkey=added')}<p data-passkey-unsupported hidden>${t.passkeyUnsupported}</p>`
    }
<h2>${t.sessionsTitle}</h2><p>${t.sessionsIntro}</p>${opts.endedEverywhere ? `<p class="ok" role="status">${t.endedEverywhere}</p>` : ''}
${sessionItems ? `<ul class="keys">${sessionItems}</ul>` : ''}
<form method="post" action="/account/sessions"><p class="hint">${t.endEverywhereText}</p><button type="submit" name="action" value="everywhere" class="secondary">${t.endEverywhere}</button></form>
${opts.googleUnlinked ? `<p class="ok" role="status">${t.googleUnlinked}</p>` : ''}${
      opts.google
        ? `<h2>${t.googleTitle}</h2><p>${t.googleLinkedText}</p><form method="post" action="/account/google"><button type="submit" name="action" value="unlink" class="secondary">${t.unlinkGoogle}</button></form>`
        : opts.googleAvailable
          ? `<h2>${t.googleTitle}</h2><p>${t.googleNotLinkedText}</p><a class="button secondary" href="/google?continue=%2Faccount">${t.linkGoogle}</a>`
          : ''
    }
${
      opts.managed.length
        ? `<h2>${t.manageApps}</h2><ul class="keys">${opts.managed
            .map((c) => {
              // Its domains, unless the name already says them ("Arcanum — kassa.club.be").
              const hosts = c.hosts.filter((h) => !c.name.includes(h));
              const used = c.lastUsedAt ? t.lastUsed(when(request, c.lastUsedAt)) : t.neverUsed;
              return `<li><div><a href="/access/${encodeURIComponent(c.id)}">${esc(c.name)}</a><div class="key-meta">${esc([...hosts, used].join(' · '))}</div></div></li>`;
            })
            .join('')}</ul>`
        : ''
    }
<a class="button secondary" href="/logout">${t.signOut}</a>`,
    status,
    {},
    { passkeys: !opts.reduced, wide: true }
  );
}

// After signing in another way: once, the offer to add a passkey (or not now).
export function passkeyOfferPage(request: Request, continueTo: string) {
  const t = texts(request);
  return page(
    request,
    t.offerTitle,
    `<h1>${t.offerTitle}</h1><p>${t.offerText}</p>
${addPasskeyButton(t, continueTo, continueTo)}
<form method="post" action="/passkey/offer">${hidden('continue', continueTo)}<button type="submit" class="secondary">${t.notNow}</button></form>`,
    200,
    {},
    { passkeys: true }
  );
}

// A restricted client someone has no access to (from /authorize or /device):
// ask its admins to be added, or see that the request is on its way.
export function accessPage(request: Request, opts: { clientId: string; clientName: string; email: string; requested: boolean; error?: ErrorKey | null }, status = 200) {
  const t = texts(request);
  const body = opts.requested
    ? `<p class="ok" role="status">${esc(t.accessRequested(opts.clientName))}</p>`
    : `<p>${esc(t.accessText(opts.clientName))}</p>${error(t, opts.error)}
<form method="post" action="/access/${encodeURIComponent(opts.clientId)}/request"><button type="submit">${t.accessRequestButton}</button></form>`;
  return page(
    request,
    t.accessTitle,
    `<h1>${t.accessTitle}</h1><p>${esc(t.signedInAs(opts.email))}</p>${body}
<a class="button secondary" href="/logout">${t.signOut}</a>`,
    status
  );
}

export interface AccessItem {
  email: string;
  status: 'assigned' | 'requested';
  role: 'member' | 'admin';
  created_at: string;
  name: string | null;
}

// A client's admins: open requests, who has access, add someone.
export function accessAdminPage(
  request: Request,
  opts: {
    clientId: string;
    clientName: string;
    // Its addresses' host names (which installation it is), and the addresses themselves.
    hosts: string[];
    redirectUris: string[];
    logoutUris: string[];
    // An installation's: its installer keeps the addresses up to date — shown, not edited here.
    byInstaller: boolean;
    restricted: boolean;
    requirePasskey: boolean;
    me: string;
    items: AccessItem[];
    notice?: string;
    error?: ErrorKey | null;
    tried?: { redirect: string; logout: string };
  },
  status = 200
) {
  const t = texts(request);
  const action = `/access/${encodeURIComponent(opts.clientId)}`;
  // Who, in one block on the left (name, then address and what else); the buttons on the right.
  const who = (i: AccessItem, extra: string[] = []) =>
    `<div><div class="key-name">${esc(i.name || i.email)}${i.email === opts.me ? ` (${t.you})` : ''}</div>${
      i.name || extra.length ? `<div class="key-meta">${esc([...(i.name ? [i.email] : []), ...extra].join(' · '))}</div>` : ''
    }</div>`;
  const buttons = (i: AccessItem, list: [string, string][]) =>
    `<form method="post" action="${action}">${hidden('email', i.email)}${list.map(([value, label]) => `<button type="submit" name="action" value="${value}" class="secondary">${label}</button>`).join('')}</form>`;
  const requests = opts.items.filter((i) => i.status === 'requested');
  const assigned = opts.items.filter((i) => i.status === 'assigned');
  const requestItems = requests.map((i) => `<li>${who(i, [when(request, i.created_at)])}${buttons(i, [['approve', t.approve], ['refuse', t.refuse]])}</li>`).join('');
  const assignedItems = assigned
    .map(
      (i) =>
        `<li>${who(i, i.role === 'admin' ? [t.adminBadge] : [])}${buttons(i, [
          i.role === 'admin' ? ['member', t.makeMember] : ['admin', t.makeAdmin],
          ['remove', t.removeAccess],
        ])}</li>`
    )
    .join('');
  return page(
    request,
    t.manageTitle(opts.clientName),
    `<h1>${esc(t.manageTitle(opts.clientName))}</h1>${opts.hosts.length ? `<p class="hint" data-testid="client-hosts">${esc(opts.hosts.join(' · '))}</p>` : ''}<p>${opts.restricted ? t.manageIntro : t.manageOpen}</p>
${opts.notice ? `<p class="ok" role="status">${esc(opts.notice)}</p>` : ''}${error(t, opts.error)}
<h2>${t.requestsTitle}</h2>${requestItems ? `<ul class="keys">${requestItems}</ul>` : `<p>${t.noRequests}</p>`}
<h2>${t.assignedTitle}</h2><ul class="keys">${assignedItems}</ul>
<h2>${t.addTitle}</h2><form method="post" action="${action}">${hidden('action', 'add')}<label for="email">${t.email}</label><input id="email" name="email" type="email" required autocomplete="off"><button type="submit">${t.add}</button></form>
<h2>${t.passkeyRuleTitle}</h2><p>${opts.requirePasskey ? `<strong>${t.passkeyRuleIsOn}</strong> ` : ''}${t.passkeyRuleText}</p>
<form method="post" action="${action}" data-testid="passkey-rule">${hidden('action', opts.requirePasskey ? 'passkey-off' : 'passkey-on')}<button type="submit" class="secondary">${opts.requirePasskey ? t.passkeyRuleOff : t.passkeyRuleOn}</button></form>
<h2>${t.addressesTitle}</h2>${
      opts.byInstaller
        ? `<p>${t.urisByInstaller}</p><ul class="keys" data-testid="client-uris">${opts.redirectUris.map((u) => `<li><code>${esc(u)}</code></li>`).join('')}</ul>`
        : `<form method="post" action="${action}" data-testid="client-uris">${hidden('action', 'uris')}<p>${t.urisHint}</p>
<label for="redirect_uris">${t.redirectLabel}</label><textarea id="redirect_uris" name="redirect_uris" class="uris" wrap="off" rows="${Math.max(2, opts.redirectUris.length + 1)}" required>${esc(opts.tried?.redirect ?? opts.redirectUris.join('\n'))}</textarea>
<label for="post_logout_redirect_uris">${t.logoutLabel}</label><textarea id="post_logout_redirect_uris" name="post_logout_redirect_uris" class="uris" wrap="off" rows="${Math.max(2, opts.logoutUris.length + 1)}">${esc(opts.tried?.logout ?? opts.logoutUris.join('\n'))}</textarea>
<button type="submit">${t.saveUris}</button></form>`
    }
<div class="links"><a href="/account">${t.accountTitle}</a></div>`,
    status,
    {},
    { wide: true }
  );
}

// Signed in, but not as one of the client's admins (often: another account
// than the one the request mail went to) — say who, and offer to switch.
export function notAdminPage(request: Request, opts: { clientId: string; clientName: string; email: string }) {
  const t = texts(request);
  const back = `/access/${encodeURIComponent(opts.clientId)}`;
  return page(
    request,
    t.manageTitle(opts.clientName),
    `<h1>${esc(t.manageTitle(opts.clientName))}</h1><p>${esc(t.notAdminAs(opts.email, opts.clientName))}</p>
<a class="button" href="/login?continue=${encodeURIComponent(back)}">${t.switchAccount}</a>`,
    403
  );
}

// /logout without a valid id_token_hint: anyone's page could send a browser
// there, so ask first (OpenID RP-Initiated Logout §2). The same parameters go
// along with the POST.
export function logoutConfirmPage(request: Request, params: Record<string, string>, action: '/logout' | '/v2/logout' = '/logout') {
  const t = texts(request);
  const host = new URL(request.url).host;
  const fields = Object.entries(params).map(([k, v]) => hidden(k, v)).join('');
  return page(request, t.signOut, `<h1>${esc(t.logoutConfirm(host))}</h1><p>${t.logoutConfirmText}</p><form method="post" action="${action}">${fields}<button type="submit">${t.signOut}</button></form>`);
}

// A client that requires a passkey (passkeys.ts passkeyRequired): sign in
// with yours - or, without one yet, add it (that session then counts).
export function passkeyRequiredPage(request: Request, opts: { continueTo: string; enroll: boolean }) {
  const t = texts(request);
  const body = opts.enroll
    ? `<h1>${t.passkeyEnrollTitle}</h1><p>${t.passkeyEnrollText}</p>${addPasskeyButton(t, opts.continueTo)}`
    : `<h1>${t.passkeyRequiredTitle}</h1><p>${t.passkeyRequiredText}</p>
<div data-passkey-box hidden><button type="button" data-passkey-login data-continue="${esc(opts.continueTo)}" data-refused="${esc(t.passkeyRefused)}">${t.withPasskey}</button></div>
<p class="error" role="alert" data-passkey-error hidden></p><p class="hint">${t.passkeyLost}</p>`;
  return page(request, opts.enroll ? t.passkeyEnrollTitle : t.passkeyRequiredTitle, body, 200, {}, { passkeys: true });
}

// An enrollment (enroll.ts): the account's first passkey, nothing else on offer.
export function enrollPage(request: Request, opts: { email: string; clientName: string }) {
  const t = texts(request);
  return page(
    request,
    t.enrollTitle,
    `<h1>${t.enrollTitle}</h1><p>${t.enrollText(esc(opts.email), esc(opts.clientName))}</p>
${addPasskeyButton(t, '/account', undefined, { options: '/enroll/options', register: '/enroll', label: t.enrollTitle })}<p data-passkey-unsupported hidden>${t.enrollUnsupported}</p>`,
    200,
    {},
    { passkeys: true }
  );
}
