# Features

Everything Porch does today, in one list, so that no change loses a feature
without saying so.

The pages are about to be reorganised: one page per check where today one
report holds them all. A reorganisation is where a feature goes missing
quietly, because nothing fails when a page simply stops linking to it. Two
tests hold this file to the code:

- `TestEveryRouteAndFlagIsListed` reads every page, API path and command-line
  flag the code registers and compares them with the lists below, both ways.
  A path or flag added without a line here fails it, and so does a line left
  here for one that is gone.
- `TestEveryFeatureNamesATestThatExists` requires each line under
  *What the pages and checks do* to name a test that exists, so the feature is
  held by something that runs.

Removing a feature is allowed. It takes removing its line in the same change,
where a reviewer sees it.

## Pages

Served by `internal/web`. *Demonstration* is porch.denyfirst.dev, built with
the `demo` tag; *self-hosted* is an installation behind its password.

- `/` — the demonstration's page: Porch in a browser window, with the checks of
  our own domain run live in it and a made-up domain beside it; on a
  self-hosted installation, a stand-in for the Overview (New check, every check
  at once, until v0.49.0).
- `/tls` — the transport check on its own page (demonstration).
- `/web` — the reach check on its own page (demonstration).
- `/names` — the names under a domain.
- `/lookalikes` — names that pass for a domain, and which of them somebody holds
  (self-hosted).
- `/check/tls` — the transport check on its own page (self-hosted).
- `/check/web` — the reach check on its own page (self-hosted).
- `/check/mail` — the mail check on its own page (self-hosted).
- `/check/dns` — the DNS check on its own page (self-hosted).
- `/check/ssh` — the SSH check on its own page (self-hosted).
- `/overview` — the latest result for every domain (self-hosted).
- `/domains` — the domains this installation may check, and their proof
  (self-hosted).
- `/history` — the reports kept, newest first, and what changed (self-hosted).
- `/watch` — scheduled checks and their messages (self-hosted).
- `/security` — the password and the second factor (self-hosted).
- `/installation` — this installation: version, updates, settings
  (self-hosted).
- `/login` — signing in.
- `/setup` — choosing the first password with the setup code.
- `/confirm` — confirming a change to how the installation is signed into.
- `/privacy` — what is kept, what a check sends, and how to stop one.
- `/terms` — the terms of use.
- `/.well-known/security.txt` — how to report a vulnerability (RFC 9116).
- `/pgp-key.txt` — the key a report can be encrypted to (demonstration).
- `/llms.txt` — the product described for language models.
- `/robots.txt` — what crawlers may read.
- `/sitemap.xml` — the pages crawlers are pointed at.
- `/security.txt` — moved to `/.well-known/security.txt`.
- `/porch` — moved to `/` (the demonstration's page was here until v0.37.0).
- `/about` — moved to `/privacy`.
- `/scanning` — moved to `/privacy#scans`.
- `/undertakings` — moved to `/privacy#promises`.
- `/docs` — moved to the documentation on GitHub.
- `/method` — moved to the TLS section of docs/checks.md.
- `/tls/method` — moved to docs/checks.md, TLS.
- `/web/method` — moved to docs/checks.md, web.
- `/mail/method` — moved to docs/checks.md, mail.
- `/dns/method` — moved to docs/checks.md, DNS.
- `/names/method` — moved to docs/checks.md, names.
- `/style.css` — the stylesheet.
- `/front.css` — the front page's own stylesheet (demonstration).
- `/app.js` — the pages' script: checks, reports, the workspace.
- `/explain.js` — what each label in a report means, with its source.
- `/theme.js` — the light and dark choice.
- `/session.js` — signing out, and the session's end.
- `/schibsted-grotesk.woff2` — the typeface, served from here.
- `/porch-icon.svg` — the icon.
- `/icon-porch.svg` — the icon, at the name the sign-in page uses.
- `/favicon.ico` — the icon for browsers that ask for it.
- `/apple-touch-icon.png` — the icon for a phone's home screen.
- `/og-porch.png` — the card a link preview shows.

## API

Served by `internal/httpapi`, `internal/access`, `internal/watch`,
`internal/updates`, `internal/vault` and `cmd/porchd`.

- `/api/v1/` — the prefix every API path is matched under.
- `/api/v1/scan` — the transport check (the path before the checks had names).
- `/api/v1/tls/scan` — the transport check.
- `/api/v1/web/scan` — the reach check.
- `/api/v1/mail/scan` — the mail check.
- `/api/v1/dns/scan` — the DNS check.
- `/api/v1/ssh/scan` — the SSH check; the demonstration refuses it.
- `/api/v1/names/scan` — the names under a domain.
- `/api/v1/lookalikes/scan` — names that pass for a domain; the demonstration
  refuses it.
- `/api/v1/verify` — whether a domain's proof is published.
- `/api/v1/stats` — the counts the demonstration publishes.
- `/healthz` — whether the service answers, and which rule set it serves.
- `/api/v1/domains` — the domain list.
- `/api/v1/domains/` — one domain on the list.
- `/api/v1/history` — the reports kept.
- `/api/v1/history/` — one report kept.
- `/api/v1/signed` — a signed report for an auditor, made from reports kept
  (self-hosted).
- `/api/v1/signed/key` — the fingerprint of the key it is signed with.
- `/api/v1/watch` — Watch's state.
- `/api/v1/watch/` — the prefix of Watch's paths.
- `/api/v1/watch/settings` — what Watch checks, and where it says so.
- `/api/v1/watch/names` — which domains Watch checks.
- `/api/v1/watch/ssh` — whose SSH server Watch checks.
- `/api/v1/watch/hosts` — which hosts on your network Watch checks.
- `/api/v1/watch/run` — a run now.
- `/api/v1/watch/test` — a test message to every channel.
- `/api/v1/internal` — internal mode's settings, and a change to them with
  the password and a fresh code (self-hosted).
- `/api/v1/internal/` — the prefix of internal mode's paths.
- `/api/v1/internal/off` — internal mode off, with the session alone.
- `/api/v1/updates` — whether a newer signed release exists.
- `/api/v1/updates/` — the prefix of the update paths.
- `/api/v1/updates/check` — asking GitHub now.
- `/api/v1/updates/daily` — the daily check on or off.
- `/api/v1/setup` — the first password, with the setup code.
- `/api/v1/session` — signing in and out.
- `/api/v1/session/confirm` — confirming it is you before a change.
- `/api/v1/session/last` — the last report this session ran.
- `/api/v1/password` — changing the password.
- `/api/v1/factor` — the second factor's state.
- `/api/v1/factor/setup` — starting the second factor.
- `/api/v1/factor/on` — turning the second factor on.
- `/api/v1/factor/off` — turning it off.
- `/api/v1/factor/recovery` — recovery codes.

## porchd flags

- `-listen` — the address the service listens on.
- `-tls-cert` — the certificate for serving HTTPS itself.
- `-tls-key` — its key.
- `-access-file` — the installation's access file: when set, nothing is served
  without signing in, and what is kept is sealed under a key the password opens.
- `-name` — the name the installation is opened by behind a reverse proxy.
- `-proxy` — the reverse proxy that name comes through.
- `-stats-file` — where the published counts are kept.
- `-resolver` — the DNS resolver the checks use.
- `-helo` — the name the mail check greets mail servers with.
- `-request-timeout` — the budget for one scan.
- `-max-concurrent` — scans running at the same time.
- `-max-connections` — connections open at once, before any request exists.
- `-max-tracked-clients` — clients the rate limit remembers.
- `-burst` — scans one client may run back to back.
- `-refill` — how long one rate-limit token takes to return.
- `-verification-token` — prints what a domain must publish to be proven.
- `-verification-secret-file` — where the proof's secret is kept.
- `-verification-requires-dnssec` — a proof only from the zone's own servers,
  validated by DNSSEC, and no challenge file.
- `-names-passive` — a passive DNS register the names check asks as well.
- `-names-passive-url` — its address.
- `-names-read-certificates` — ask each name that answers for its certificate.
- `-names-read-zone` — ask the domain's name servers to hand over the zone.
- `-names-walk-proofs` — follow the zone's DNSSEC absence proofs to list names.
- `-version` — the version, the rule sets, and what this build may reach.
- `-licences` — the licences of Porch and of what it is built from.

## porch-scan flags

- `-check` — which check: tls, web, mail, dns, ssh, names or lookalikes.
- `-json` — the report as JSON.
- `-sarif` — also write the findings to a file as SARIF 2.1.0, for GitHub's
  Security tab and other code scanning tools.
- `-timeout` — the budget for one target.
- `-allow-private` — permit private, loopback and link-local addresses.
- `-resolver` — the resolver to ask.
- `-helo` — with `-check mail`, the name given to each mail server with EHLO.
- `-dkim-selector` — DKIM selectors to look for keys under.
- `-ssh-sign-in` — also ask an SSH server which ways of signing in it takes.
- `-dkim-common` — look under the selectors mail providers document.
- `-limits` — print the limits of the method, then exit.
- `-names` — names you already have, for the names check.
- `-names-file` — the same, from a file.
- `-ranges` — address ranges you own, read for their reverse DNS names.
- `-passive` — a passive DNS register the names check asks as well.
- `-passive-url` — its address.
- `-read-certificates` — ask each name that answers for its certificate.
- `-read-zone` — ask the domain's name servers to hand over the zone.
- `-walk-proofs` — follow the zone's DNSSEC absence proofs to list names.
- `-verification-token` — prints the TXT records that prove a domain, then exits.
- `-verification-secret-file` — where the proof's secret is kept.
- `-version` — the version and the rule sets.
- `-licences` — the licences of Porch and of what it is built from.

## What the pages and checks do

Each line names a test that holds it.

- An installation behind a reverse proxy, such as Nginx Proxy Manager, Caddy or
  Traefik, opened by a name of its own over HTTPS, with each visitor's own
  allowance for signing in.
  `TestItsOwnNameIsAnsweredThroughItsOwnProxyAlone`
  `TestBehindAProxyEachVisitorSignsInAsThemselves`
- The five questions on every report of more than one check, under what to
  fix, answered from the rules.
  `TestThePageAsksTheQuestionsTheRulesAnswer`
- The post-quantum band, reported and not graded.
  `TestThePostQuantumBandIsNotGraded`
- Every label in a report explained, with its source.
  `TestEveryReportLabelIsExplained`
- The report and the command line show the same facts.
  `TestBothFacesOfTheReportShowTheSameFacts`
- A report says what it measured and where it reached.
  `TestTheCoverageLineSaysWhatWasReached`
- A server that accepts TLS 1.0 and TLS 1.1 is told of both, in one finding,
  and two reports are compared by the version table's own.
  `TestBothRetiredVersionsAreNamed` `TestSayingBothRetiredVersionsTogetherIsNotNew`
  `TestTheFindingForBothRetiredVersionsIsNotCompared`
- The security contact, read only where it is served as text/plain: a page at
  its address is not the file.
  `TestAPageThatAnswersThereIsNotTheFile`
- Files that should never be served, recognised by what they are.
  `TestEachFileIsRecognisedByWhatItIs`
- Services that should never face the internet, asked once and sent nothing.
  `TestAnOpenServiceIsReportedAndSentNothing`
- A domain's registration read over RDAP.
  `TestTheRegistrationIsReadAndOnlyTheDomainIsNamed`
- Route signatures (RPKI) for each address.
  `TestEachAddressGetsItsRoutesState`
- DANE records checked against the mail server's certificate.
  `TestAnEndEntityRecordMatchesTheLeafWhateverItsNameAndDates`
- Where DMARC reports go, and whether the destination agreed.
  `TestAnExternalDestinationIsAskedWhetherItAgreed`
- The Overview: the latest result for every domain, asking nothing new.
  `TestTheOverviewAsksNothingNew`
- A domain with nothing kept yet leads from the Overview to a check's page.
  `TestADomainNotYetCheckedLeadsToACheckPage`
- What changed between two reports, compared only where it means something.
  `TestAReportIsComparedOnlyWhereTheComparisonMeansSomething`
- The history, sealed, newest first and bounded, with what was checked from
  your network in a list of its own; the Overview reads the internet's
  reports alone, and a report is compared only with one checked from the
  same place.
  `TestTheHistoryIsNewestFirstAndBounded` `TestNothingOnDiskIsReadable`
  `TestWhereAReportWasCheckedFromIsKeptWithIt` `TestHistoryAndTheOverviewKeepYourNetworkApart`
  `TestAReportFromYourNetworkIsNotWhatWatchReadsFromTheInternet`
- A signed report for an auditor, from the reports kept: a page to read, the
  data, a signature on each that OpenSSH checks, and the requirements of PCI
  DSS, ISO/IEC 27001 and NIS2 each finding touches.
  `TestEachFileOfASignedReportIsSignedOnItsOwn` `TestOpenSSHAcceptsWhatIsSignedHere`
  `TestEveryRuleSaysWhichRequirementsItTouches`
  `TestASignedReportIsOfferedForWhatIsKeptAndSendsNothing`
- The domain list and its proof.
  `TestTheDomainListAddsListsAndRemoves` `TestDomainsOffersAProof`
- Watch: only what was chosen, on its schedule.
  `TestWatchChecksOnlyWhatWasChosen` `TestWhenTheScheduleLooks`
- Watch checks the SSH server of a name where that was chosen apart, off until
  it is, and counts a host key no kept report has shown.
  `TestSSHIsWatchedOnlyWhereItWasChosenApart` `TestSSHHasASwitchOfItsOwnOnThePage`
  `TestAHostKeyNoReportHasShownIsSomethingToLookAt`
- Two SSH reports compared say that the host key is another one, with both.
  `TestAnotherHostKeyIsSaidWhereTwoReportsAreCompared`
- SSH asks which ways of signing in a server takes, a password among them, only
  where that is chosen for the check: one request as `porch-check` with no
  password and no key. One that lets it in is graded insecure.
  `TestTheQuestionAboutSigningInCarriesNothingToSignInWith`
  `TestTheQuestionAboutSigningInIsPutOnlyWhereItWasChosen`
  `TestTheAnswerAboutSigningInIsReadForWhatItIs`
  `TestARealOpenSSHAnswersTheQuestion` `TestSigningInIsAskedOnlyWhereARequestChoseIt`
  `TestTheChoiceAboutSigningInSaysWhatItLeaves` `TestTheRowSaysHowAServerSignsPeopleIn`
- Mail asks the domain's own mail servers what the six ports people's mail
  programs use offer: encryption, its version, the certificate, and whether a
  password is taken before it. No sign-in is sent.
  `TestMailProgramsPortsAreAskedOnlyAtTheDomainsOwnServers`
  `TestAServerSetUpAsTheStandardHasIt` `TestWhatIsOfferedBeforeEncryption`
  `TestAClosedPortAndABadCertificateAreSaid` `TestNothingFromBeforeEncryptionIsKept`
  `TestMailProgramsPortsAreGradedByTheStandard` `TestAPortThatDidNotSayIsNotAPass`
  `TestMailProgramsPortsAreDrawnInBothFaces` `TestWhereAServiceAnswersIsRead`
- A mail server is not held to what it allows itself, where Porch runs on it.
  `TestWhatAServerAllowsItselfIsNotReported` `TestAServerIsNotAskedWhatItAllowsItself`
- DNS asks a name server inside the domain, never a provider's, which software
  it runs, and keeps the product and never the version. Reported, not graded.
  `TestOnlyTheDomainsOwnServersAreAskedWhichSoftwareTheyRun`
  `TestAServerIsAskedWhichSoftwareItRuns`
  `TestANameServersAnswerKeepsTheNameAndNotTheVersion`
  `TestWhatAServerSaysItRunsIsDrawnInBothFaces`
- Mail offers a domain that sends none the three records that say so, only where
  nothing published says it uses mail, and marks which are there.
  `TestTheLockIsOfferedOnlyWhereNothingSaysTheDomainUsesMail`
  `TestTheLockSaysWhichRecordsAreThere` `TestTheLockIsReadFromTheZone`
  `TestTheLocksRecordsAreTheDocumentsOwn` `TestTheMailLockIsDrawnInBothFaces`
- Reach lists who else is on the page: each other host, whose it is where that
  is known, what the page gets from it and what that lets it do.
  `TestWhoElseSaysWhatEachHostCanDo` `TestAServiceAPagesScriptNamesIsRead`
  `TestAHostIsKnownByTheDomainItIsUnder` `TestWhoElseIsOnThePageIsDrawnInBothFaces`
  `TestWhoElseIsOnThePageReachesTheReport`
- A page that runs a script from polyfill.io is graded insecure.
  `TestAScriptFromPolyfillIsGraded`
- Transport makes one QUIC handshake on UDP 443, says whether HTTP/3 answers,
  with which key exchange and which certificate, and grades a certificate met
  only there (porch-tls-v13).
  `TestAHandshakeFinishesHoweverTheServerSpeaks`
  `TestAServerThatDoesNotSpeakItIsSaidToBeThat` `TestThePacketsAreTheStandardsOwn`
  `TestWhatAServerCanCostIsBounded` `TestAPacketFromSomebodyElseIsDropped`
  `TestTheCertificateServedOverHTTP3IsGraded` `TestTheHTTP3RowSaysWhatAnswered`
  `TestWhatToDoAboutHTTP3IsSaid` `TestTheHTTP3RowIsDrawnInBothFaces`
- Transport asks the certificate's authority when it wants the certificate
  renewed, at Let's Encrypt and Google Trust Services, and says whether that is
  ahead, now or gone by. Reported, not graded; Watch counts one gone by.
  `TestTheAuthorityIsAskedWhenToRenewWhatItVouchesFor`
  `TestTheAuthorityIsAskedWhereItSaysItAnswers` `TestAnAnswerThatIsNoWindowIsNotOne`
  `TestTheCertificateIsNamedAsTheStandardNamesIt`
  `TestTheRenewalRowSaysWhenAndWhetherItHasGoneBy`
  `TestACertificateOverdueForRenewalIsSomethingToLookAt`
  `TestACertificateOverdueForRenewalIsSaid`
- The command line writes the findings of every check that grades as SARIF, once
  each, and never for a report that graded nothing: an empty list reads as
  nothing wrong.
  `TestEveryFindingIsInTheListOnce` `TestAReportThatGradedNothingHasNoList`
  `TestAFindingIsTheSameOneInTheNextList` `TestAHostIsWrittenAsARelativeAddress`
  `TestTheFindingsAreWrittenForWhatWasGraded` `TestEveryCheckThatGradesWritesItsFindings`
- Names that pass for a proven domain, made from it by fixed rules, and which of
  them are registered and can take mail. Only the resolver is asked; nothing
  connects to any of them, nothing is graded and nothing is kept.
  `TestTheNamesAreMadeByTheRules` `TestALabelIsEncodedAsTheStandardEncodesIt`
  `TestWhoHoldsANameAndWhetherItTakesMail` `TestANameTheResolverDidNotAnswerForIsNotFree`
  `TestNothingButTheResolverIsAsked` `TestLookalikesAreOnlyLookedForForAProvenDomain`
  `TestLookalikesAreDrawnInBothFaces`
- Watch counts code in the page from a host no kept report has listed there, and
  two Reach reports compared name it.
  `TestNewCodeInThePageIsSomethingToLookAt` `TestCodeThatAppearedInThePageIsSaid`
- Watch on your network: each host chosen apart, off until chosen, checked
  from your network with what was checked there before, and never named in
  a message.
  `TestWatchChecksAHostOnYourNetworkOnlyWhereChosen` `TestAHostOnYourNetworkIsComparedWithYourNetworkAndNeverNamed`
  `TestTheHostsWatchChecksAreKeptSealedAndBounded` `TestWatchOffersHostsOnYourNetworkApart`
- Watch's messages by Telegram, never naming the token.
  `TestTelegramSendsAndNeverSaysItsToken`
- Watch's messages by mail, over TLS only.
  `TestMailGoesOnlyOverTLS`
- A quiet week is said once a week.
  `TestAQuietWeekIsSaidOnceAWeek`
- Nothing is reachable without signing in.
  `TestNothingIsReachableWithoutSigningIn`
- Guessing the password is limited.
  `TestGuessingIsLimited`
- The second factor: TOTP, and guarding its own changes.
  `TestTOTPIsRFC6238` `TestTheSecondFactorGuardsItsOwnChanges`
- The password opens the key, and neither is on disk.
  `TestThePasswordAndTheKeyAreNotOnDisk`
- The setup code sets the first password once, and expires.
  `TestTheSetupCodeSetsTheFirstPasswordOnce` `TestASetupCodeExpires`
- A newer release is believed only signed, in its version's namespace.
  `TestOnlyASignedListIsRead` `TestAListIsReadOnlyInItsVersionsNamespace`
- Internal mode's settings (self-hosted, under This installation): the
  networks it may reach, offered from those this server is connected to, with
  a word where it runs in a container, the operator's resolver and
  certificate authority, shown by its fingerprint, sealed, changed only with
  the password and a fresh second-factor code, typed into six boxes and sent
  only by Save, and turned off with the session alone. The page names what is
  never reached. SSH, Transport and Reach are the checks that use them.
  `TestAChangeIsSavedOnlyWithThePasswordAndACode`
  `TestEverySettingIsCheckedBeforeTheCodeIsSpent` `TestTurningOffNeedsOnlyTheSession`
  `TestAChangeKeepsTheAuthorityWithoutSendingIt` `TestThePageNamesTheNeverListTheDialerHolds`
  `TestTheOfferedNetworksSayWhenPorchRunsInAContainer` `TestThePageIsToldWhenItRunsInAContainer`
- A code from the app is sent by its sixth digit at sign-in and in Confirm
  it's you; a recovery code by the button.
  `TestACodeFromTheAppIsSentByItsSixthDigit`
- Each check page asks for the name its check reads: a host under the domain
  for Transport, Reach and SSH, a mail domain under it for Mail, and the
  domain alone for DNS.
  `TestEachCheckAsksForTheNameItReads`
- SSH from your network (self-hosted, on the SSH page): one host by
  address or by a name the operator's resolver answers, read through internal
  mode's dialer at the address it located, the report saying so and in which
  range. Mail and DNS refuse a request from the network.
  `TestAnSSHCheckFromYourNetworkConnectsOnlyWhereInternalModeSays`
  `TestACheckFromYourNetworkAsksOneHost` `TestAServerOnYourNetworkIsReadThroughTheDialerGiven`
- SSHFP from your network: a named host's fingerprints are asked of the
  operator's resolver alone, over TCP through internal mode's dialer, and
  compared with the host key; a host given by its address has no name to ask
  about and is graded on the rest (porch-ssh-v2).
  `TestANameIsLocatedWithTheResolverThatNamedIt` `TestATCPClientNeverAsksOverUDP`
  `TestAHostGivenByItsAddressIsGradedWithoutAFingerprint`
- Transport from your network (self-hosted, on the Transport page): one
  host on 443, read through internal mode's dialer at the address it located,
  asking nobody but the host, so no name on your network leaves it; the
  report says where and in which range. Your certificate authority, where one
  was given, is trusted for these checks alone, and the report says it, not a
  public root, vouched.
  `TestATLSCheckFromYourNetworkConnectsOnlyWhereInternalModeSays`
  `TestATLSCheckFromYourNetworkConnectsOnlyToTheAddressGiven`
  `TestYourCertificateAuthorityIsTrustedForAScanFromYourNetworkAlone`
- A leaf your certificate authority signed itself is a complete chain, and
  the report counts one certificate as one (porch-tls-v11).
  `TestALeafYourAuthoritySignedItselfIsACompleteChain`
  `TestAChainYourAuthorityVouchedForSaysWhoOnThePage`
- Every certificate a server presents is read against your authority, the one
  older clients get as well, and none is held to the lifetime a public
  authority is limited to; a longer one is reported, not graded (porch-tls-v12).
  `TestEveryCertificateFromYourAuthorityIsReadAgainstIt`
  `TestALongLifetimeFromYourOwnAuthorityIsReportedAndNotGraded`
  `TestTheLifetimeRowNamesNoLimitWhereNoneApplies`
  `TestAPublicChainIsNotReadAgainstYourAuthority`
- A finding from your network says how to fix a host there: a certificate
  from your own authority, with a request to have it sign, and never from a
  public one, which would publish the host's name. The report says your
  authority decided the chain where it did, and does not say a revocation list
  was asked where none was.
  `TestNoFixFromYourNetworkNamesAPublicAuthority` `TestFromYourNetworkOnlyTheFixDiffers`
  `TestAReportFromYourNetworkSaysOnlyWhatIsTrueThere`
  `TestAReachFindingFromYourNetworkSaysHowToFixAHostThere`
- Reach from your network (self-hosted, on the Reach page): one site by
  its name, on 443 and 80, read through internal mode's dialer at the address
  it located. A redirect is followed only on the same name; neither the other
  form of the name, its IPv6 addresses nor the HSTS preload list is asked.
  Certificates are verified against the public roots and your certificate
  authority together, and the report says so, where it was checked from and
  in which range.
  `TestAReachCheckFromYourNetworkConnectsOnlyWhereInternalModeSays`
  `TestAReachCheckFromYourNetworkConnectsOnlyToTheAddressGiven`
  `TestYourAuthorityIsAddedToTheRootsAReachCheckTrusts`
- A check from your network (self-hosted): The internet or Your network,
  offered once internal mode is on, on the pages of the checks the service
  can ask from there. From the network one host is typed in place of a
  domain, no proof of control is asked, and the report says
  it was checked from your network; Check again asks from there too, and what
  changed is read against the report kept before it from your network. The
  line under the field says what to type, and that a name needs a resolver
  where none is set, before anything runs.
  `TestACheckPageOffersYourNetworkWhereTheServiceAnswersIt`
  `TestTheNetworkLineSaysWhatToTypeAndWhyANameNeedsAResolver`
  `TestACheckFromYourNetworkSaysSoAndAsksNoProof`
  `TestThePagesAreToldWhichChecksAnswerFromYourNetwork`
- Check again, under a finding: the check it came from runs again, alone, and
  the report says whether the finding is still there.
  `TestAFindingCanBeCheckedAgainByItsOwnCheck`
- A report opens on what to fix: the findings, worst first, under its head,
  with a link to the first; the questions, the post-quantum band and the board
  of checks under them; what was measured below, its Observed and Not
  established folded behind their counts. The command line prints the same
  order.
  `TestAReportOpensOnWhatToFix` `TestTheCommandLineOpensOnWhatToFix`
  `TestEveryMeasuredNoteStartsFoldedAndSaysWhatItHolds`
- Each finding says where it was seen: the rows of its check's card that
  settle it, each a link to its row, in the words the command line prints.
  `TestEveryRuleSaysWhereItWasSeen` `TestEveryRowAFindingNamesIsOneItsCheckDraws`
  `TestAFindingLinksToTheRowsThatSettleIt` `TestTheTerminalSaysWhereAFindingWasSeen`
- Post-quantum readiness on the Overview: each name at the website, the mail
  servers and SSH, from the reports already kept, not graded.
  `TestTheOverviewSaysPostQuantumReadinessForEachPlace`
  `TestTheSSHPostQuantumAnswerIsTheServersLine` `TestTheSSHPostQuantumOfferIsReadFromTheList`
- Watch counts a certificate newly listed in the public logs, valid and not
  the one the server presents, as a thing to look at; a renewal put in place
  is not.
  `TestANewCertificateInTheLogsIsSomethingToLookAt`
  `TestTheCertificatesTheLoggedLineCountsAreListed`
- A mail server that offers a password sign-in before encryption, read from
  the EHLO reply already sent, graded weak, and never signed in to.
  `TestAPasswordSignInBeforeEncryptionIsGradedWeak` `TestTheSignInOfferIsSaidAsItIs`
  `TestTheSignInOfferedBeforeEncryptionIsReadAndNeverTaken`
  `TestASignInOfferedBeforeEncryptionReachesTheReport`
- What the Content-Security-Policy leaves open for scripts, read as a browser
  applies every policy in the headers and the page's head, reported and not
  graded.
  `TestTheScriptPolicyIsReadAsABrowserReadsIt` `TestAPolicyNotReadIsNotGuessedAt`
  `TestScriptNotesSayWhatIsOpenAndAreNotGraded` `TestOnlyAPolicyInTheHeadIsApplied`
  `TestWhatThePolicyAllowsReachesTheReport`
- The HTTPS record and Encrypted Client Hello, on port 443: the record read
  through the resolver, and the handshake a browser makes with its key,
  reported and not graded.
  `TestTheHTTPSRecordIsAskedOnlyForPort443` `TestTheECHHandshakeTellsItsAnswersApart`
  `TestTheECHLineSaysWhatABrowserDoes` `TestAnHTTPSRecordIsReadWhole`
  `TestTheECHKeyIsTheOneABrowserWouldOffer` `TestAnUnreadPublicNameCertificateAccusesNobody`
- The SSH check: one connection to port 22, closed before any login, graded
  by porch-ssh-v3, and not offered by the demonstration.
  `TestAServerIsReadWholeAndNothingIsSentPastTheExchange`
  `TestEachSSHRuleIsRaisedByItsOwnCondition`
  `TestTheSSHEndpointTakesAHostName` `TestTheDemonstrationDoesNotReadSSHServers`
- Each check has a page of its own that runs that check alone, with no box
  to tick, says what it reaches and which rule set grades it, and is listed
  in the rail under Checks. Nothing runs every check at once: New check did,
  until v0.49.0, and what the checks found together is the Overview's.
  `TestEveryCheckHasItsOwnPage` `TestACheckPageRunsThatCheckAlone`
  `TestACheckPageRunsItsCheckWithoutABox`
  `TestTheRailListsEachCheckUnderChecks`
  `TestACheckPageDrawsOnlyItsOwnCheck`
- Each check's page shows its check's last run of this sign-in again, kept
  on the session by the names of its reports and never in the browser; a run
  of one check keeps the others'.
  `TestTheLastRunIsTheSessionsAndNotHistorysNewest` `TestACheckPageDrawsOnlyItsOwnCheck`
- Each check's page and the Overview show the update commands for a newer
  release.
  `TestTheUpdateCommandsVerifyInTheReleasesNamespace`
- The demonstration does not watch and does not check for updates.
  `TestTheDemonstrationDoesNotWatch` `TestTheDemonstrationDoesNotCheck`
