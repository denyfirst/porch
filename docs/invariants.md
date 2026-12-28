# Security invariants

Each rule below is something that must be true of Porch, where the code
enforces it, and the tests that fail if it stops being true. CI checks that
every test named here exists.

Two rules apply to every change:

- **Guard the action, not the entrance.** A check in an HTTP handler protects
  that handler. A check where the connection is opened protects every caller,
  including the ones not written yet.
- **Every guard gets a test that tries to defeat it.** Not a test that the
  happy path works: a test that the guard refuses.

The reasoning behind each rule, and how it came about, is in the comments of
the tests that guard it and in this file's history.

---

## Network

### N1 — Outbound connections refuse non-public addresses

*Enforced in:* `internal/safedial`, by default in `safedial.Dialer`

*Reached through:* `tlsprobe.Prober.dial`, which selects safedial when `Dial`
is nil

*Guarded by:* `TestCheckAddrBlocks`, `TestEmbeddedIPv4FormsAreBlocked`,
`TestSpecialPurposeBlockDoesNotReachDelegatedSpace`,
`TestDefaultDialerRefusesPrivateTargets`,
`TestZeroScannerRefusesPrivateTargets`, `TestPrivateTargetsAreRefused`

A second dialer, `safedial.Inside`, reaches private addresses for internal
mode, under rules of its own (N17), and refuses every dial in the
demonstration build (N6). The SSH, TLS and Reach checks asked from the
operator's network dial through it, and nothing else in porchd does (N2).

### N2 — porchd reaches a private address only through internal mode

The HTTP service has no option of its own that reaches a private address.
The one setting that names private networks is internal mode's
(`internal/inside`): off until it is turned on, with the password and a
fresh second-factor code (N18), each range held to safedial's rules for a
range and the resolver to the rules `safedial.Inside` holds every address to
(N17). SSH, TLS and Reach are the checks that read them. Asked from the
operator's network, each connects to the one address internal mode located,
in the range that admits it, through `safedial.Inside` on its own ports
(22; 443; 443 and 80), and to nothing else. None asks anybody but the host
and the operator's own resolver, since each other question would name the
host outside: SSH asks for a named host's fingerprints that resolver alone,
the one already asked for its address, reached through `safedial.Inside` on
port 53 over TCP, and asks nothing for a host given by its address; TLS asks neither the certificate transparency logs,
the revocation lists and responders, the certificate's authority about
renewing it, nor public DNS for which authorities
may issue or for the HTTPS record, nor this machine's resolver, nor is HTTP/3
tried, nor does it
connect to any other port on the host; Reach follows a redirect only on the
same name, and asks neither the other form of the name, its IPv6
addresses, this machine's resolver nor the HSTS preload list, while the
files a site should never serve are asked of the host through the same
dialer. The operator's certificate authority, where one was given, is
trusted for these checks alone. For TLS a chain it vouches for is reported
as trusted by it, never by a public root, and the rules that bind a public
authority are not applied to it, whichever of the server's certificates it
is; a leaf it signed itself is a complete chain, as a leaf a root signed would
be. A chain a public root vouches for is never read against it. Reach trusts
the public roots and it together, as a browser in the operator's organisation
does, says so, and leaves which of them vouched to TLS. What a finding from the network advises
is never a public authority, which would put the host's name in the public
logs when the advice was followed: the fix is one the operator's own authority
can sign. Mail and DNS refuse a request from the network, and a private
address as N1 says. What a check from the network
finds is kept apart from what the internet sees: History keeps where each
report was checked from and lists the two apart, a report is compared only
with one checked from the same place, and the Overview reads no report from
the network. Watch checks a domain from the internet and a host on the
network from the network, each compared only with what was seen from the
same place (N16).

*Enforced by:* the absence of any other option in `internal/httpapi`;
`internal/inside` (`Settings.Check`, `Settings.Locate`),
`safedial.CheckInsideRange`, `safedial.CheckInside`,
`internal/httpapi.Server.handleInside`, `internal/sshscan.Scanner.ScanInside`,
`internal/scan.Scanner.ScanInside`, `certinfo.Options.YourAuthority`,
`policy.FromYourNetwork`, `internal/webscan.Scanner.ScanInside`,
`webprobe.Prober.OneHost`, and `internal/httpapi.FromNetwork`, which is what the pages offer the choice by.

*Guarded by:* `TestPrivateTargetsAreRefused`, `TestInternalModeStartsOff`,
`TestEverySettingIsCheckedBeforeTheCodeIsSpent`,
`TestARangeIsAPrivateNetworkThisMachineSitsOn`,
`TestNothingIsLocatedWhileInternalModeIsOff`,
`TestAnAddressIsLocatedOnlyWhereInternalModeMayReach`,
`TestANameIsAskedOfTheOperatorsResolverAlone`,
`TestANameIsLocatedWithTheResolverThatNamedIt`,
`TestATCPClientNeverAsksOverUDP`,
`TestALeafYourAuthoritySignedItselfIsACompleteChain`,
`TestOnlySSHTransportAndReachAreCheckedFromYourNetwork`,
`TestWhereAReportWasCheckedFromIsKeptWithIt`,
`TestAReportFromYourNetworkIsNotWhatWatchReadsFromTheInternet`,
`TestAHostOnYourNetworkIsComparedWithYourNetworkAndNeverNamed`,
`TestHistoryAndTheOverviewKeepYourNetworkApart`,
`TestThePagesAreToldWhichChecksAnswerFromYourNetwork`,
`TestACheckPageOffersYourNetworkWhereTheServiceAnswersIt`,
`TestAReachCheckFromYourNetworkConnectsOnlyWhereInternalModeSays`,
`TestAReachCheckFromYourNetworkConnectsOnlyToTheAddressGiven`,
`TestAReachCheckFromYourNetworkTrustsTheAuthorityInternalModeHandsOver`,
`TestYourAuthorityIsAddedToTheRootsAReachCheckTrusts`,
`TestALeakProberThatCannotBeHeldToTheDialerIsNotAsked`,
`TestAReachCheckFromYourNetworkNeedsANameAndItsDialer`,
`TestAnSSHCheckFromYourNetworkConnectsOnlyWhereInternalModeSays`,
`TestAServerOnYourNetworkIsReadThroughTheDialerGiven`,
`TestATLSCheckFromYourNetworkConnectsOnlyWhereInternalModeSays`,
`TestATLSCheckFromYourNetworkConnectsOnlyToTheAddressGiven`,
`TestATLSCheckFromYourNetworkTrustsTheAuthorityInternalModeHandsOver`,
`TestYourCertificateAuthorityIsTrustedForAScanFromYourNetworkAlone`,
`TestTheOperatorsAuthorityComesWithWhereTheCheckConnects`,
`TestYourAuthorityIsNamedOnlyWhereItVouched`,
`TestACounterFromYourOwnAuthorityIsNotAccused`,
`TestEveryCertificateFromYourAuthorityIsReadAgainstIt`,
`TestAPublicChainIsNotReadAgainstYourAuthority`,
`TestALongLifetimeFromYourOwnAuthorityIsReportedAndNotGraded`,
`TestACertificateYourAuthorityIssuedOwesNoBrowserAReceipt`,
`TestAChainYourAuthorityVouchedForSaysWhoOnThePage`,
`TestNoFixFromYourNetworkNamesAPublicAuthority`,
`TestAReportFromYourNetworkSaysOnlyWhatIsTrueThere`,
`TestAReachFindingFromYourNetworkSaysHowToFixAHostThere`

### N3 — Only implicit-TLS ports are dialled, and a fixed list of services that should not face the internet

*Enforced in:* `internal/scan`, in `Scanner.Scan`, unless `AllowAnyPort`;
`internal/quicprobe.Prober`, the one thing here that speaks UDP to a scanned
host: port 443 alone, one handshake, through `internal/safedial.Dialer.DialUDP`,
which takes an address and never a name;
`internal/scan.Scanner.prober`, passed to `internal/safedial.Dialer`;
`internal/exposure.Services` and `internal/exposure.Prober.Probe`, which dial
only those ports, through safedial, at two addresses at most, and send nothing;
`internal/sshscan.Scanner.dialer`, which dials port 22 alone, through safedial,
and sends nothing past the first half of one key exchange: no user name, no
authentication request, nothing encrypted; unless `Scanner.AskSignIn` is set,
which `internal/httpapi.Server.sshFor` sets for one request that chose it and
the command line for `-ssh-sign-in`, and which then sends one request to sign in
with neither a password nor a key;
`internal/mailports.Prober`, which dials the six ports mail programs use, each
through a dialler that allows that one alone, and sends no sign-in, and
`internal/mailscan.Scanner.readClientPorts`, which asks it of at most four hosts,
named by the domain, inside it and not behind an alias

*Lifted by:* the command line only

*Guarded by:* `TestScannerEnforcesPortsByDefault`, `TestCheckPort`,
`TestAUDPSocketIsRefusedAsAConnectionIs`, `TestTheHandshakeGoesThroughTheGuard`,
`TestAllowedPortsAreImplicitTLS`, `TestThePortAllowListReachesTheDialer`,
`TestTheAllowListReachesTheDialer`,
`TestTheDefaultDiallerReachesOnlyPort25OnPublicAddresses`,
`TestOnlyTheExchangersTheDomainNamesAreAsked`,
`TestTheServiceAsksExchangersOnlyWhereItRequiredProof`,
`TestTheRelayQuestionIsBoundedAndOnlyAskedWhenWanted`,
`TestAnExchangerThatAcceptsTheRecipientIsReported`,
`TestWhatTheRelayQuestionCouldNotEstablishIsSaidAsThat`,
`TestTheRelayQuestionGoesOnlyToTheDomainsOwnExchangers`,
`TestAnExchangerBehindAnAliasIsNotAskedAboutRelay`,
`TestAnOpenRelayIsGradedAndSilenceIsNot`,
`TestTheRelayQuestionIsAskedOverEncryptionWhereThereIsOne`,
`TestTheRelayAnswerReachesBothFacesOfTheReport`,
`TestAnExchangerThatChoosesAnOldVersionIsSaidToAcceptIt`,
`TestARefusalAndASilenceAreTwoAnswers`,
`TestTheOldVersionQuestionNeedsTheWholeOpening`,
`TestTheOldVersionQuestionIsAskedOnlyWhereItAddsSomething`,
`TestOldTLSOnAnExchangerIsGradedByWhatItStillSpeaks`,
`TestTheOldVersionAnswerReachesBothFaces`,
`TestAnOpenServiceIsReportedAndSentNothing`,
`TestOneAddressOfEachFamilyIsAsked`, `TestThePrivateNetworkIsNeverAsked`,
`TestNoAddressIsNotAnAnswer`, `TestTheListIsFixedAndEachEntrySaysWhy`,
`TestAScanSaysWhichRiskyServicesAnswer`,
`TestTheExposureLineNamesWhatAnswered`,
`TestTheDefaultDiallerReachesOnlyPort22OnPublicAddresses`,
`TestAServerIsReadWholeAndNothingIsSentPastTheExchange`,
`TestNoListIsSentThatTheServerCannotMatch`,
`TestTheQuestionAboutSigningInCarriesNothingToSignInWith`,
`TestTheQuestionAboutSigningInIsPutOnlyWhereItWasChosen`,
`TestSigningInIsAskedOnlyWhereARequestChoseIt`,
`TestMailProgramsPortsAreAskedOnlyAtTheDomainsOwnServers`,
`TestTheDefaultDiallerAllowsTheOnePortAlone`,
`TestAServerSetUpAsTheStandardHasIt`, `TestWhatIsOfferedBeforeEncryption`,
`TestWhatAServerSendsIsBounded`

### N4 — Every network operation is bounded

*Enforced in:* `internal/safedial` (`Timeout`, `TotalTimeout`, `MaxAddrs`),
`internal/tlsprobe` (`HandshakeTimeout`, `TotalTimeout`), `internal/httpapi`
(`RequestTimeout`), `internal/rawhello.Ask` (the context's deadline on the
connection), `internal/rawhello.ReadReply` (at most the bytes an answer needs),
`internal/budget.ShortOf`, applied by `internal/scan` (the lookups after the
handshakes), `internal/mailscan.readExchangerTLS` and
`internal/webprobe.Prober.Probe`; `internal/smtptls.Prober.dialer`

*Guarded by:* `TestCallerDeadlineWins`, `TestTotalTimeoutBoundsTheOperation`,
`TestAskStopsWhenTheContextDoes`, `TestNoMoreIsReadThanTheAnswerNeeds`,
`TestAskStopsWhenTheContextIsCancelledWithoutADeadline`,
`TestASilentExchangerIsBounded`, `TestAnEnormousLineIsNotReadToItsEnd`,
`TestAReplyThatNeverEndsIsBounded`,
`TestARecordFromAnotherProtocolVersionIsNotBelieved`,
`TestAnOversizedRecordIsNotBelievedWhateverFollows`,
`TestOnlyAServerHelloIsAnAcceptance`,
`TestAServerHelloSplitAcrossRecordsIsNotGuessed`, `FuzzReadReply`,
`TestASlowLogSearchDoesNotCostTheReport`,
`TestExchangersThatNeverAnswerDoNotCostTheReport`,
`TestOpeningAConnectionIsBoundedApartFromTheConversation`,
`TestNothingIsAskedAfterTheExchangers`,
`TestAMeasurementAfterTheChainsDoesNotCostTheReport`,
`TestTheQuestionsAfterAMeasurementEndShortOfTheDeadline`,
`TestAMonitorThatNeverAnswersDoesNotCostTheRecords`,
`TestAThirdPartyAskedFirstLeavesHalfTheTime`

### N6 — The public deployment connects only to hosts this project owns

*Enforced in:* `internal/demo` (`demo.go`, `demo_on.go`, `demo_off.go`),
`internal/scan.Scanner.Scan`, `internal/webscan.Scanner.Scan`,
`internal/httpapi.Server.handleScan`, `internal/httpapi` (`check`, `target`),
`internal/web/assets/index.html`, `scripts/build.sh`, `docs/releasing.md`,
`internal/safedial.Inside.DialContext`, which refuses every dial when
`demo.Enabled`, and `internal/scan.Scanner.ScanInside` and
`internal/webscan.Scanner.ScanInside`, which refuse to start

*Guarded by:* `TestTheOrdinaryBuildIsNotADemonstration`,
`TestTheDemonstrationHasNoInternalMode`,
`TestTheDemonstrationHasNoInternalSettings`,
`TestTheDemonstrationRefusesACheckFromYourNetwork`,
`TestTheDemonstrationScansNothingFromYourNetwork`,
`TestTheDemonstrationReadsNoSiteFromYourNetwork`,
`TestInternalModeExistsOnlyBehindThePasswordAndNotOnTheDemonstration`,
`TestTheWebScannerRefusesAHostThisProjectDoesNotOwn`,
`TestARefusedHostIsNeverConnectedTo`,
`TestTheOrdinaryWebScannerIsNotADemonstration`, `TestTheWebRefusalNamesNoHost`,
`TestAMistypedTargetIsToldItIsMistyped`,
`TestEveryHostOfferedIsOneThisScannerWillReach`,
`TestTheTagSwitchesTheWebScannerToo`,
`TestTheDemonstrationListMatchesAtLabelBoundaries`,
`TestABlankEntryAdmitsNothing`, `TestTheBuildTagTouchesNothingElse`,
`TestTheDemonstrationBuildRefusesAHostItDoesNotOwn`,
`TestTheDemonstrationSSHCheckRefusesAHostItDoesNotOwn`,
`TestTheDemonstrationRefusalNamesNoHost`, `TestTheDemonstrationListIsNotEmpty`,
`TestTheTagIsWhatSwitchesIt`, `TestEveryHostOfferedIsOneTheScannerWillReach`,
`TestTheDemonstrationPageOffersWhatItCanScan`,
`TestTheDemonstrationPageSaysWhatItIsAndWhereTheToolIs`,
`TestTheDemonstrationRefusalIsAnsweredAndCounted`,
`TestEveryRefusalCodeCanBeProduced`,
`TestTheWebEndpointWalksTheSameChainOfGuards`,
`TestTheWebEndpointRefusesAPortRatherThanDroppingIt`,
`TestOneScanAllowanceCoversBothChecks`,
`TestTheTargetBudgetIsSharedBetweenTheChecks`,
`TestAnAddressIsRefusedTheSameWayOnBothEndpoints`,
`TestTheHandlerNeverAcceptsATargetTheProbeWouldRefuse`,
`TestTheWebTargetIsFoldedBeforeAnythingSeesIt`,
`TestTheWebEndpointDoesNotAnswerAGet`,
`TestAVersionSaysWhichHostsTheBinaryWillReach`,
`TestTheVersionOutputCarriesTheReachLine`,
`TestTheDemonstrationBuildIsReleasedAndDeployed`,
`TestTheDemonstrationDoesNotCheck`

### N7 — An HTTP request is one GET of the root, and no path is ever invented

One `GET` of `/` over HTTPS and over plaintext; after that, only the addresses
a `Location` header names, and the last page reached over HTTPS once more with
an `Origin` header naming a site that cannot exist, its answer not followed and
its body not read. A name in an inventory that is an alias to a hosting service
on a fixed list is asked `GET /` once, nothing followed and nothing kept. The
only other paths ever asked for are files that
exist to be read by strangers: `/.well-known/security.txt`,
`/.well-known/mta-sts.txt` where a zone announces a policy, and
`/.well-known/porch-challenge` for proof of control — and the fixed list in
`internal/leaks.Files` of files that must never be served, each asked for by
name, never derived from anything the site said, and nothing they hold kept.

*Enforced in:* `internal/webprobe`, `internal/markup`,
`internal/webprobe.Prober.pageFacts`, `internal/webprobe.Prober.cors`,
`internal/webscan.Scanner.Scan`,
`internal/httpapi.Server.operatorView`, `internal/leaks.Files`,
`internal/leaks.Prober.Probe`, `internal/webscan.withLeaks`

*Guarded by:* `TestTheAddressesAreKeptOnlyWhereTheCallerAsked`,
`TestANameTheServiceSaysNobodyClaimedIsSaid`,
`TestOnlyTheServicesOwnAnswerCounts`, `TestNoRequestIsMadeOfANameOffTheList`,
`TestWhichAliasesAreAServicesOwn`,
`TestTheSecondRequestGoesToTheLandingPageWithOnlyTheOriginAdded`,
`TestNoPageReachedOverTLSIsNotAskedWhomItTrusts`,
`TestTheQuestionSaysTheScanRanOutRatherThanThatThePageWouldNotAnswer`,
`TestASiteThatAnswersEverythingHasNothingExposed`,
`TestEachFileIsRecognisedByWhatItIs`, `TestALookAlikeIsNotTheFile`,
`TestASiteNotReachedIsNotASiteWithNothingExposed`,
`TestTheListIsFixedAndEveryEntryRecognisesSomething`,
`TestServedSecretsAreGradedByWhatTheyGiveAway`,
`TestTheLeaksLineSaysWhatWasChecked`, `TestAServedSecretIsGradedAndShown`,
`TestTheCommandLinePrintsTheSecurityContacts`,
`TestTheServicePrintsSecurityContactsOnlyWhereItRequiredProof`,
`TestTheContactsKeptAreBoundedAndTheCountIsNot`,
`TestAContactIsCleanedBeforeItIsKept`,
`TestTheRevocationAddressesAreKeptOnlyWhereAskedFor`,
`TestTheCommandLineNamesTheRevocationAddresses`,
`TestTheRevocationAddressesFollowTheOperatorsView`,
`TestTheOperatorsOwnCopyShowsTheWholeReport`,
`TestWhereRevocationIsCheckedIsNamedWhenItIsKnown`,
`TestARevocationAddressIsCleanedBeforeItIsKept`,
`TestTheOtherFormIsAskedEvenWhereTheNameItselfIsDead`,
`TestTheOtherFormIsAskedOnceAndNotFollowed`,
`TestTheOtherFormOfANameIsDerivedAndNotSearchedFor`,
`TestTheOtherFormGoesThroughWhateverDecidesWhatMayBeReached`,
`TestTheOtherFormOfTheNameRowSaysHowTheTwoAgree`,
`TestTheOtherFormWithNoAddressIsSaidToNotResolve`,
`TestWhereThisNameLandsReachesTheRowAboutTheOtherForm`,
`TestWhichPublishedAddressesCanBeTried`,
`TestWhatAnIPv6HandshakeSaysAboutTheCertificate`,
`TestTheIPv6RowSaysWhichKindOfNoItFound`,
`TestWhoAFailedIPv6ConnectionIsAboutDependsOnThisMachine`,
`TestWhatCountsAsThisMachineHavingIPv6`,
`TestTheIPv6MeasurementRunsOnAScanAndReachesTheReport`,
`TestAScanThatRanOutOfTimeSaysSoRatherThanBlamingTheHost`,
`TestADeadlineDuringTheIPv6HandshakeIsNotTheLocalNetworksFault`,
`TestTheOtherFormSaysTheScanRanOutWhenTheDeadlinePassesMidRequest`,
`TestTheSecurityContactSaysTheScanRanOutRatherThanThatTheFileIsMissing`,
`TestNothingIsLookedUpOrDialledWithNoTimeLeft`,
`TestTheReachDecisionIsNotAskedWithNoTimeLeft`,
`TestWhatIsReadIsCountedAndNotKept`, `TestASignatureIsNotReadAsFields`,
`TestTheThreeKindsOfNothing`,
`TestTheSecurityContactRowSaysWhichNothingItFound`,
`TestEveryWellKnownAddressInTheSourceIsNamedHere`,
`TestTheListAndTheWrittenPromiseAgree`,
`TestCoversRefusesAnAddressNobodyDecidedOn`,
`TestOnlyTheRootIsRequestedUnlessTheServerSaysOtherwise`,
`TestARedirectChainIsRecordedInOrder`,
`TestTheRedirectLimitStopsTheChainAndSaysSo`,
`TestARelativeLocationIsResolvedAgainstTheAddressThatSentIt`,
`TestALocationWithAnotherSchemeIsNotFollowed`,
`TestALocationCarryingCredentialsIsStrippedBeforeItIsFollowed`,
`TestARedirectsTokenIsFollowedAndNotKept`, `TestRedactAddress`,
`TestAnOverlongLocationIsNotFollowed`, `TestOnlyTheGradedHeadersAreRecorded`,
`TestACookieValueIsNeverRecorded`, `TestCookieAttributesAreRead`,
`TestTheScopeAttributesAreRead`,
`TestTheScopeAttributesDidNotAddSomewhereForAValue`,
`TestTheRecommendedHeadersAreReportedAndNotGraded`,
`TestTheBodyIsNotReadByDefault`, `TestTheBodyIsNotReadUnlessItIsAskedFor`,
`TestThePageIsReadWhenItIsAskedFor`, `TestSomethingThatIsNotAPageIsNotRead`,
`TestTheMediaTypeIsReadWithoutItsParameters`, `TestARedirectsBodyIsNotRead`,
`TestAThreeHundredWithNowhereToGoIsAPage`, `TestALongPageIsBoundedAndSaysSo`,
`TestTheDemonstrationShowsItsOwnEstateWhole`,
`TestTheScannerDecidesWhetherThePageIsRead`, `TestNoMarkupReachesTheResult`,
`TestNothingButTheHostSurvives`, `TestAServiceAPagesScriptNamesIsRead`,
`TestWhoElseIsOnThePageReachesTheReport`,
`TestOnlyAnExplicitPlaintextAddressCounts`,
`TestACommentedOutReferenceIsNotOne`, `TestWhatIsInsideAScriptIsNotMarkup`,
`TestAClosingTagInCapitalsStillCloses`, `TestALongPageIsTruncatedAndSaysSo`,
`TestTheZeroValueIsNotACleanPage`,
`TestAPageLoadingItsOwnThingsRecordsNothing`, `TestAnotherOriginIsRecorded`,
`TestASiblingSubdomainIsAnotherOrigin`, `TestThePagesOwnHostIsFolded`,
`TestWithNoHostNothingIsThirdParty`, `TestIntegrityIsReadWhereABrowserReadsIt`,
`TestAnEmptyIntegrityIsNotIntegrity`,
`TestIntegrityIsNotRecordedWhereItDoesNothing`,
`TestASchemeRelativeAddressIsReadAsThePagesOwnScheme`,
`TestNothingOverTLSIsBlocked`,
`TestAReferenceCanBeBothPlaintextAndAnotherOrigin`,
`TestAnAddressIsReadAsABrowserResolvesIt`,
`TestABaseElementMovesRelativeAddresses`,
`TestAnEmptyAddressIsNotABaseReference`, `TestAnotherPortIsAnotherOrigin`,
`TestEveryAddressInASrcsetIsRead`, `TestAFormActionOnAControlIsAFormAction`,
`TestAStylesheetAmongOtherRelationsIsAStylesheet`,
`TestAReadThatFailsPartWayIsWhatWasSeen`,
`TestAnIncompleteReadSaysWhatItCouldNotSee`,
`TestAnIncompletePageReachesTheGrading`,
`TestWhatThePagePullsInFromElsewhereReachesTheReport`,
`TestAPageLoadingItsOwnThingsIsToldNothing`,
`TestPlaintextIsAnsweredBeforeIntegrity`,
`TestTheUserAgentIdentifiesTheToolAndWhereToReadAboutIt`,
`TestAnEmptyUserAgentIsNotAvailable`, `TestABareHostnameIsRequired`,
`TestTheDefaultDiallerRefusesPrivateAddresses`,
`TestTheDefaultDiallerRefusesPortsOtherThanEightyAndFourFourThree`,
`TestTheClientFollowsNothingByItself`,
`TestNoProxyStandsBetweenThisAndTheHost`, `TestTheTwoChainsAreIndependent`,
`TestEveryAddressThisProjectSendsOutResolves`

### N8 — Some names are refused before anything connects to them

*Enforced in:* `internal/exclusion`, `internal/scan.Scanner.Scan`,
`internal/webscan.Scanner.Scan`, `internal/httpapi.Server.handleScan`

*Guarded by:* `TestExcludedNamesAreRefused`,
`TestExclusionMatchesAtLabelBoundaries`,
`TestOrdinaryGovernmentSitesAreNotExcluded`,
`TestExclusionIgnoresCaseAndTrailingDot`, `TestOperatorCanAddNames`,
`TestScannerRefusesExcludedNames`, `TestTheWebScannerRefusesAnExcludedName`,
`TestTheWebExclusionRefusalNamesNoHost`,
`TestTheWebScannerScansANameThatIsNotExcluded`,
`TestTheExclusionListIsNotOverriddenByTheDeploymentList`,
`TestEveryRefusalCodeCanBeProduced`

### N9 — A deployment scans only estates it has been shown control of

*Enforced in:* `internal/verify`, `internal/challenge`,
`internal/scan.Scanner.Scan`, `internal/webscan.Scanner.Scan`,
`internal/httpapi.New`, `internal/httpapi.Server.UseWebScanner`,
`internal/httpapi.Server.handleVerify`, `internal/httpapi.Server.operatorView`,
`internal/web.Installation.Whole`, `cmd/porchd.verificationScope`

*Guarded by:* `TestTheChallengeIsReadFromTheZonesOwnServersAndNoResolver`,
`TestGlueFromOutsideItsZoneIsNotBelieved`,
`TestAnAliasIsWalkedFromTheRootAndNotBelieved`,
`TestAWalkThatNeverEndsIsBounded`,
`TestTheZonesOwnServersDecideAndNotAResolver`,
`TestTheServiceReadsTheChallengeFromTheZone`,
`TestTheFlagsThatOpenedAServiceAreRefused`, `TestNoServiceFlagTurnsProofOff`,
`TestNoCommandLineFlagTurnsProofOff`, `TestNoGuideDownloadsAWithdrawnBinary`,
`TestTheSecurityPolicySaysWhichVersionsAreSupported`,
`TestEveryTargetIsProvenBeforeAnythingIsChecked`,
`TestTheCommandLineKeepsItsOwnSecretAndAsksNoResolver`,
`TestTheCommandLineProvesBeforeItChoosesACheck`,
`TestAProofThatCouldNotBeReadIsNotAPass`,
`TestOnlyTheWebCheckAcceptsTheServedFile`,
`TestOneRecordCoversTheServiceAndTheCommandLine`,
`TestTheCommandLineOnTheServerUsesTheServicesSecretAndChangesNothing`,
`TestAServerHoldsTheReleaseAndNothingElse`,
`TestEveryCheckAsksForProofWhereItConnects`, `TestARunAsksTheZoneOncePerName`,
`TestAnAddressIsNotCheckedFromTheCommandLine`,
`TestTheOperatorsOwnCopyShowsTheWholeReport`,
`TestTheOperatorsOwnCopySaysItShowsTheWholeReport`,
`TestAPublishedTokenCoversTheZone`, `TestADomainThatProvedNothingIsRefused`,
`TestATokenFromOneDomainDoesNotProveAnother`,
`TestATokenFromAnotherDeploymentIsNotAccepted`,
`TestTheTokenIsFoundAmongOtherRecords`, `TestAScopeThatCannotCheckRefuses`,
`TestALookupFailureIsNotAnUnverifiedDomain`, `TestTheRefusalNamesNoHost`,
`TestTheWalkDoesNotReachForAPublicSuffix`,
`TestTheMostSpecificNameIsAskedFirst`, `TestATokenIsStableAndSpellable`,
`TestTheTLSScannerRefusesAnUnverifiedNameBeforeDialling`,
`TestTheTLSScannerScansAVerifiedName`,
`TestTheTLSScannerNeedsNoProofByDefault`,
`TestAnUnverifiedNameIsRefusedBeforeAnythingIsDialled`,
`TestAVerifiedNameIsScanned`, `TestNoScopeMeansNoProofIsRequired`,
`TestAnExcludedNameIsRefusedAsExcludedRatherThanAsUnproven`,
`TestEveryScanningEndpointRequiresProofOfControl`,
`TestTheVerifyEndpointNamesTheRecordAndSaysWhetherItIsThere`,
`TestTheVerifyEndpointReadsWhatTheChecksRead`,
`TestAnOpenDeploymentHasNothingToVerify`,
`TestAFailedChallengeLookupIsNotUnverified`,
`TestTheVerifyEndpointHasTheScanGuards`, `TestTheVerifyRecordsAreBounded`,
`TestProvingDomainsDoesNotSpendTheScanAllowance`,
`TestSignedProofIsReportedAndCanBeRequired`,
`TestTheVerifyEndpointSaysWhetherTheProofWasSigned`,
`TestSignedProofOnlyNeedsProofAndReachesTheScope`,
`TestDomainsSaysWhetherTheProofWasSigned`,
`TestProofLookupsInFlightAreBounded`, `TestTheProofDefaultsToTheNameItself`,
`TestAMissingSecretIsCreatedAndThenKept`,
`TestTheSecretIsCreatedByStartingAndNotByAsking`,
`TestAServiceWithoutProofDoesNotStart`,
`TestTheComposeFileTakesAwayWhatItSays`,
`TestTheProofDialogIsOfferedOnlyWhereProofIsRequired`,
`TestTheConsoleAsksForProofBeforeItRuns`,
`TestOnlyTheEndpointsThatOpenNothingAskWithoutScanning`,
`TestAServedFileIsNotReportedAsProofForEveryCheck`,
`TestAnUnprovenNameOpensTheDialog`, `TestAProvenDomainReachesTheProbe`,
`TestTheConstructorGivesEveryCheckTheSameBoundary`,
`TestReplacingTheWebScannerCannotDropTheBoundary`,
`TestTheVerificationRefusalStatesTheRuleWithoutRepeatingTheTarget`,
`TestALookupFailureIsNotAnsweredAsUnproven`, `TestAServedFileProvesTheHost`,
`TestAServedFileProvesNoOtherName`,
`TestAServedFileDoesNotProveACheckThatLeavesTheBrowsersPorts`,
`TestTheZoneProofCoversEverySurface`, `TestAFileWithTheWrongTokenIsRefused`,
`TestAFailedFetchIsNotAHostThatPublishedNothing`,
`TestAHostServingNoFileIsRefusedRatherThanErrored`,
`TestNoFetcherMeansOnlyTheZoneProofWorks`,
`TestAHostWithAZoneProofIsNeverFetchedFrom`,
`TestOnlyTheChallengePathIsRequested`,
`TestAMissingFileIsNoChallengeRatherThanAnError`,
`TestAnEmptyFileIsNoChallenge`, `TestARedirectIsNotFollowed`,
`TestAFetchFailureNamesNoInfrastructure`,
`TestTheDefaultDiallerRefusesPrivateAddresses`,
`TestAChallengeIsNotReadOverAnUntrustedConnection`,
`TestAFileProofDoesNotOpenTheTLSCheck`, `TestAFileProofOpensTheWebCheck`,
`TestAFileProofDoesNotOpenAnotherName`

### N10 — A redirect is a connection the scanned server chose

*Enforced in:* `internal/webprobe.Prober.chain`, `internal/webprobe.walk`,
`internal/webscan.Scanner.reachable`, and from the operator's network
`internal/webscan.Scanner.ScanInside`, which follows none to another name
(N19)

*Guarded by:* `TestARedirectIsNotFollowedToAHostTheCallerRefuses`,
`TestARedirectIsFollowedToAHostTheCallerAllows`, `TestANilReachFollowsAnyHost`,
`TestTheHostAskedAboutIsNotAskedAgain`, `TestOneQuestionPerDistinctHost`,
`TestTheHostIsFoldedBeforeTheBoundaryIsAsked`,
`TestARefusedRedirectIsNotReportedAsTheRedirectLimit`,
`TestARedirectToAnExcludedDomainIsNotFollowed`,
`TestARedirectOutOfTheVerifiedZoneIsNotFollowed`,
`TestARedirectInsideTheVerifiedZoneIsFollowed`,
`TestARedirectIsNotFollowedWhenTheBoundaryCannotBeAsked`,
`TestTheRedirectRefusalNamesNoHost`,
`TestARedirectOffTheDemonstrationIsNotFollowed`,
`TestARedirectInsideTheDemonstrationIsFollowed`

### N11 — An address a certificate names is an address the scanned party chose

*Enforced in:* `internal/crl`, `internal/scan.Scanner.Scan`,
`internal/scan.listStatus`, `internal/policy.GradeStapling`,
`internal/policy.RevocationLine`

*Guarded by:* `TestAReportThatAskedTheResponderSaysSo`,
`TestACertificateOnTheListIsRevoked`, `TestACertificateNotOnTheListIsGood`,
`TestAListTheIssuerDidNotSignIsRefused`,
`TestAListFromAKeyNotCertifiedToSignListsIsNotAnAnswer`,
`TestOnlyAVersion3IssuerMustSayItSignsLists`,
`TestAListThatDoesNotCoverTheCertificateIsNotAnAnswer`,
`TestAListScopedToThisCertificateStillAnswers`,
`TestARealIssuingDistributionPointIsRead`, `TestAStaleListIsNotAnAnswer`,
`TestAListNotYetInEffectIsNotAnAnswer`,
`TestAnOversizedListIsRefusedRatherThanTruncated`,
`TestASerialIsComparedAsANumber`, `TestOnlyHTTPAddressesAreFetched`,
`TestCredentialsInADistributionPointAreStripped`,
`TestACertificateNamingNoListSaysSo`, `TestWithoutTheIssuerThereIsNoAnswer`,
`TestAListThatWasNotServedEstablishesNothing`,
`TestSomethingThatIsNotAListIsNotParsedAsOne`,
`TestNoReasonDescribesTheMachine`,
`TestTheDefaultDiallerRefusesPrivateAddresses`,
`TestAnUnknownListStatusIsNotAnAnswer`,
`TestTheOrdinaryBuildReadsTheRevocationList`,
`TestTheDemonstrationReadsItsOwnRevocationList`,
`TestTheRevocationLimitDescribesThisBuild`,
`TestAListThatNamesTheCertificateIsReported`,
`TestAListThatDoesNotNameTheCertificateSaysAsOfWhen`,
`TestAListThatCouldNotBeReadSaysWhy`, `TestOneWithdrawalIsOneFinding`,
`TestADeploymentThatReadsNoListIsUnchanged`

### N12 — A question that names the domain goes to the source that holds the answer, and only about a name the scan may reach

*Enforced in:* `cmd/porch-scan.httpsEndpoint`, `cmd/porchd.httpsEndpoint`,
`internal/policy.UnaccountedLine`, `internal/scan.Scanner.searchLogs`,
`internal/ctsearch`, `internal/ctsearch.SearchEstate`, `internal/ctsearch.Cached`,
`cmd/porchd.demoMonitor`, `cmd/porchd.certSpotter`,
`cmd/porch-scan.certSpotter`, `cmd/porchd.removedFlags`,
`internal/rdap`, `internal/rdap.Client.Lookup`,
`internal/dnsscan.Scanner.readRegistration`,
`internal/hstspreload`, `internal/webscan.withPreload`,
`internal/rpki`, `internal/dnsscan.Scanner.readRoutes`,
`cmd/porch-scan.removedFlags`, `internal/liveness`,
`internal/liveness.Checker.one`, `internal/liveness.Checker.unclaimed`,
`internal/dnsclient.withPort`,
`internal/dnsnames`, `internal/dnsnames.Reader.Under`, `internal/inventory`,
`internal/inventory.Merge`, `internal/inventory.Inventory.Hosts`,
`cmd/porch-scan.printNamesNow`, `cmd/porch-scan.saysLogs`,
`cmd/porch-scan.saysRecords`, `internal/httpapi.handleNames`,
`internal/httpapi.Server.inventory`, `internal/httpapi.keptInventories`,
`internal/httpapi.Server.records`, `internal/httpapi.Server.live`,
`internal/inventory.Inventory.WithLiveness`, `internal/inventory.Sources`,
`internal/passivedns`, `internal/passivedns.SecurityTrails.Under`,
`internal/passivedns.VirusTotal.Under`, `internal/certnames`,
`internal/certnames.Reader.Under`, `internal/liveness.Answering`,
`internal/ptrnames`, `internal/ptrnames.Reader.Under`,
`internal/ptrnames.Addresses`, `internal/httpapi.Server.operatorOnly`,
`internal/httpapi.parseRanges`, `internal/inventory.Name.MarshalJSON`,
`internal/inventory.Inventory.MarshalJSON`, `internal/ptrnames.Reverse`,
`internal/dnsclient.Client.LookupPTR`, `cmd/porch-scan.rangesNamed`,
`internal/inventory.Inventory.Unasked`, `internal/httpapi.Server.presented`,
`internal/passivedns.looksLikeAName`, `cmd/porch-scan.registerNamed`,
`cmd/porchd.namesRegister`, `internal/ctsearch.under`,
`internal/scan.Scanner.searchLogs`, `internal/scan.sameSerial`,
`internal/policy.LoggedLine`, `internal/policy.DescribeLogged`,
`cmd/porch-scan.tlsScanner`, `internal/zonenames`,
`internal/zonenames.Reader.Under`, `internal/zonenames.Found.keep`,
`internal/dnsclient.Client.Transfer`, `internal/dnsclient.transferNames`,
`internal/dnsclient.readTransferMessage`,
`internal/httpapi.Server.ReadZoneTransfers`, `internal/httpapi.zoneReader`,
`cmd/porch-scan.saysZone`, `internal/nsecnames`,
`internal/nsecnames.Reader.Under`, `internal/dnsclient.Client.LookupNSEC`,
`internal/inventory.FromNSEC`, `internal/httpapi.Server.WalkAbsenceProofs`,
`internal/httpapi.absenceWalker`, `cmd/porch-scan.saysNsec`,
`internal/knownnames`, `internal/knownnames.From`,
`internal/knownnames.ReadFile`, `internal/knownnames.MaxNames`,
`internal/inventory.FromOperator`, `cmd/porch-scan.namesGiven`,
`cmd/porch-scan.saysKnown`, `cmd/porch-scan.onlyGiven`,
`internal/httpapi.DefaultMaxInventoryBytes`,
`internal/inventory.Inventory.Readings`,
`internal/inventory.Inventory.Failures`, `internal/web.consoleChecks`,
`internal/web.consoleCheck`, `internal/policy.Informational`,
`cmd/porch-scan.shortInventory`, `cmd/porch-scan.runNames`,
`cmd/porch-scan.printNamesLimits`

*Guarded by:* `TestTheDemonstrationListsItsOwnEstate`,
`TestTheDemonstrationKeepsTheInventoryItProduced`,
`TestTheDemonstrationIsWiredToListItsOwnEstate`,
`TestAKeptInventoryIsProducedAgainWhenItAgesOut`, `TestAFailedSearchIsNotKept`,
`TestTheHostsCertificatesAloneDoNotEstablishAnInventory`,
`TestAnInventoryOnlyTheEmptyHostListAnsweredIsNotKept`,
`TestVisitorsArrivingTogetherAskOneQuestion`,
`TestKeepingNothingProducesAnInventoryForEveryCaller`,
`TestEveryPageOfAPagedAnswerIsRead`, `TestAnEstatePastTheBoundSaysItWasCut`,
`TestOneCertificateUnderTwoIdentifiersIsOne`, `TestEachStateIsItsOwnAnswer`,
`TestNothingPrivateIsEverDialled`, `TestAnEstatePastTheBoundIsCut`,
`TestWhatEachNameIsDoingIsTheFirstThingOnTheLine`,
`TestNamesSurviveAReportThatEstablishedNoStatus`,
`TestAWildcardIsNeverAskedAboutAsAName`,
`TestAResolverAddressWorksWithoutAPort`,
`TestANameSaysWhatItIsDoingAndWhenItWasLastCovered`,
`TestRateLimitingIsSaidPlainly`,
`TestTheKeyIsSentAsACredentialAndNotWrittenDown`,
`TestOnlyThePasswordMakesACallerTheOperator`,
`TestAnInstallationWithNoScopeGivesNoInventory`,
`TestVerificationIsEnforcedForTheOperatorToo`,
`TestTheMonitorIsNotDescribedToSomebodyWhoProvedNothing`,
`TestAnInventoryIsOnlyProducedForAProvenDomain`,
`TestAnInstallationWithNoVerificationProducesNoInventory`,
`TestTheDemonstrationInventoriesNoEstate`,
`TestNeitherSourceIsReadForAnUnprovenDomain`,
`TestTheZoneIsReadOnlyForAProvenDomain`,
`TestAnInstallationNotToldToReadAZoneDoesNot`,
`TestATransferThatStopsPartWayThroughSaysItWasCut`,
`TestAZoneIsReadFromTheServerThatHandsItOver`,
`TestATransferRecordCannotReachPastItsMessage`,
`TestAServerThatRefusesATransferIsNotAFailure`,
`TestEveryServerRefusingIsNotAFailure`,
`TestADelegationThatCannotBeReadIsNotARefusal`,
`TestTheReportSaysWhatTheZoneHandedOver`, `TestTheZoneHandsOverItsOwnList`,
`TestWhatAServerSendsIsCleanedBeforeItIsKept`,
`TestWhatAZoneHandedOverIsItsOwnSource`,
`TestAnAddressRangeIsWalkedForTheOperatorAndNobodyElse`,
`TestACheckRefusesAddressRanges`, `TestARangeTooWideIsRefusedByTheService`,
`TestARangeTooWideToWalkIsRefused`, `TestTheRangesAreReadAndRefusedEarly`,
`TestWhatAReverseRecordSaysIsCleanedBeforeItIsKept`,
`TestWhatTheAddressesAnswerTo`,
`TestAResolverThatAnsweredNothingIsNotAnEmptyRange`,
`TestNamingNoRangeAsksNothing`, `TestTheReportSaysWhatTheAddressesAnsweredTo`,
`TestTheReverseNameIsTheOneAResolverAnswers`,
`TestTheNameAnAddressAnswersToIsRead`,
`TestANameWithNoDateCarriesNoneInTheJSON`, `TestEveryInstallationHasAResolver`,
`TestEveryInstallationIsWiredAResolver`,
`TestNoServedPageLeaksATemplateAction`,
`TestWhatAnAddressAnsweredToIsItsOwnSource`,
`TestNoCertificateIsReadForAnUnprovenDomain`,
`TestNothingIsSentToAHostAfterTheHandshake`,
`TestAnsweringAreTheNamesSomethingIsListeningOn`,
`TestACertificateNobodyTrustsIsStillRead`,
`TestUnaskedAreTheNamesNothingHasAskedAboutYet`,
`TestTheServiceReadsTheCertificatesTheHostsPresent`,
`TestTheDomainsOwnCertificateIsReadWhenNothingElseNamedAHost`,
`TestADomainThatDidNotAnswerIsNotAskedForItsCertificate`,
`TestWhatAHostPresentedIsItsOwnSource`, `TestAReportThatAskedNoHostSaysSo`,
`TestTheReportSaysWhatTheHostsPresented`, `TestTheNamesAHostPresents`,
`TestAHostThatDoesNotAnswerIsCountedAndNotInvented`,
`TestAskingNoHostsIsNotAFailure`,
`TestANameFromACertificateBelongsToTheEstateOnlyOnALabelBoundary`,
`TestWhatAHostSaysIsCleanedBeforeItIsKept`,
`TestNoRegisterIsBuiltUntilOneIsNamedWithAKey`,
`TestWhatARegisterSaysIsCleanedBeforeItIsKept`,
`TestANameFromARegisterBelongsToTheEstateOnlyOnALabelBoundary`,
`TestEveryPageOfARegistersAnswerIsRead`,
`TestACursorThatDoesNotMoveEndsTheWalk`,
`TestAnEstatePastTheRegistersPageBoundSaysItWasCut`,
`TestARegisterIsNotFollowedToAnotherAddress`,
`TestWhatARegisterRefusedIsSaidPlainly`,
`TestNothingHeldIsNotTheSameAsNothingEstablished`,
`TestAWildcardWithNoRegisterSaysNothingLookedBehindIt`,
`TestTheReportSaysWhatARegisterObserved`,
`TestTheServiceReadsTheRegisterOnlyForAProvenDomain`,
`TestAnInstallationWithNoRegisterSaysItAskedNone`,
`TestARegisterThatWasNeverAskedIsNotAnEmptyRegister`,
`TestWhatARegisterObservedIsItsOwnSource`,
`TestARegisterThatWasCutSaysSoInTheInventory`,
`TestWhatARegisterHasSeenUnderADomain`,
`TestNoNameIsProbedForAnUnprovenDomain`,
`TestTheProbeTheServiceBuildsRefusesPrivateDestinations`,
`TestANameNothingReachedIsStillInTheReport`,
`TestWhatEachNameIsDoingGoesBesideTheName`,
`TestAnEstateWhereNothingAnswersWasStillAsked`,
`TestAnInstallationWithNoResolverSaysTheRecordsWereNotRead`,
`TestTheServiceReadsBothSourcesForAProvenDomain`,
`TestBothFacesSayTheSameThingAboutWhatTheInventoryMisses`,
`TestEveryNameSaysWhatNamedIt`, `TestTwoSpellingsOfOneHostAreOneHost`,
`TestOneHostNamedTwiceIsOneName`, `TestTheWindowSurvivesTheMerge`,
`TestASourceThatFailedIsNotAnEmptyEstate`,
`TestAnInventoryMissingASourceSaysWhichOne`,
`TestARecordSourceWithNoShortLabelIsStillCarried`,
`TestEverySourceIsAReadingAndEveryReadingIsListed`,
`TestThePageDrawsALineForEverySourceTheInventorySends`,
`TestThePageReadsTheNameFieldsTheAPISends`,
`TestAWalkOfTheAbsenceProofsIsItsOwnSource`,
`TestTheReportSaysWhatTheProofsListed`,
`TestTheAbsenceProofsAreWalkedOnlyForAProvenDomain`,
`TestAnInstallationNotToldToWalkProofsDoesNot`,
`TestAZoneWithNoPlainProofsSaysSo`, `TestASignedZoneListsItself`,
`TestAChainThatDoesNotComeRoundIsCut`, `TestAChainThatLeavesTheDomainStops`,
`TestAZoneThatNeverComesRoundIsStopped`,
`TestTheListIsTakenAsGivenAndHeldToTheDomain`,
`TestAFileIsOneNameToALineWithRoomForNotes`,
`TestAListSomebodyGaveIsItsOwnSource`, `TestAListLongerThanAnEstateIsRefused`,
`TestAListLongerThanAnEstateIsRefusedByTheService`,
`TestAListOfNamesIsReadForAProvenDomainAndNoOther`,
`TestACheckRefusesAListOfNames`,
`TestTheConsoleOffersTheInventoryAsADoorNotABox`,
`TestTheDemonstrationOffersTheInventoryAsADoor`,
`TestARegisterIsAskedOnlyOverHTTPS`,
`TestTheCertificatesTheLoggedLineCountsAreListed`,
`TestTheCertificatesTheLoggedLineCountsArePrinted`,
`TestResemblanceSaysWhatMatches`, `TestAMatchIsNotCalledSafe`,
`TestTheNameIsFoldedIntoTheQuery`,
`TestAwkwardNamesDoNotEscapeTheQuery`,
`TestNothingThatIsNotAnAnswerReadsAsNoneFound`,
`TestAnEmptyAnswerIsNotAFailure`, `TestWhatTheMonitorSaysIsBoundedAndStripped`,
`TestALongHistoryIsBoundedAndSaysSo`,
`TestAnOversizedAnswerIsRefusedRatherThanTruncated`,
`TestAnEmptyNameIsNotSearchedFor`,
`TestASerialFromAMonitorIsComparedAsANumber`,
`TestTheDemonstrationSearchesTheLogsForItsOwnName`,
`TestTheDemonstrationSearchesItsOwnNameAndKeepsItsReports`,
`TestAKeptReportIsScannedOnceAnIntervalAndSaysItsAge`,
`TestACheckKeptForLongerIsKeptForLonger`,
`TestKeepingOneCheckLongerKeepsNothingOnItsOwn`,
`TestKeepingACheckThatDoesNotExistStops`,
`TestEveryDeploymentAsksTheMonitorThatKeepsUp`,
`TestOnlyAnAnsweredReportIsKept`, `TestWithoutAnIntervalEveryCallerIsScanned`,
`TestTheOrdinaryBuildSearchesTheLogsWhenAsked`, `TestNoSearcherMeansNoSearch`,
`TestEveryScanAsksTheMonitorAndTheAuthority`,
`TestARemovedFlagIsRefusedWithItsReason`,
`TestTheRegistrationIsReadAndOnlyTheDomainIsNamed`,
`TestADomainUnderASuffixIsFoundAboveIt`,
`TestNothingThatIsNotARegistrationReadsAsOne`,
`TestARegistryIsAskedOnlyOverHTTPS`, `TestTheListIsReadOnceAndKept`,
`TestAListThatCannotBeReadIsNotHammered`, `TestATopLevelNameIsNotAskedAbout`,
`TestARegistryLockIsAllThreeServerProhibitions`,
`TestTheRegistrationReachesTheReport`, `TestNoRegistryAsksNothing`,
`TestTheRegistryIsAskedWhereAScanMayReach`,
`TestTheRegistrationLineSaysWhenAndWhetherItIsLocked`,
`TestARegistrationNotEstablishedClaimsNothing`,
`TestTheListIsAskedAboutTheHost`, `TestOnlyWhatTheServiceDefinesIsBelieved`,
`TestARedirectIsNotFollowed`, `TestThePreloadListSitsBesideTheHeader`,
`TestAnAnswerIsKeptForAnHour`,
`TestEachAddressGetsItsRoutesState`, `TestTheWorstOriginDecides`,
`TestAnAnswerThatDoesNotParseIsNoAnswer`, `TestTheAddressesAreBounded`,
`TestAServiceThatCannotBeReachedSaysSo`, `TestTheRoutesReachTheReport`,
`TestTheRoutesLineCountsEachState`,
`TestADeploymentThatSearchedNoLogsSaysNothing`,
`TestAFailedSearchIsNotAnEmptyEstate`, `TestOneCertificateInUseReadsAsSettled`,
`TestACertificateNotPresentedIsSaidPlainly`,
`TestWhatTheLogsHoldIsNeverGraded`,
`TestTheReportSaysSubdomainsWereNotSearched`,
`TestATruncatedListSaysSoAndKeepsItsCount`,
`TestANameBelongsToTheEstateOnlyOnALabelBoundary`,
`TestWhatTheInventoryKeepsAndWhatItCounts`,
`TestAnEmptyInventoryIsStillAnAnswer`,
`TestANameFromALogIsCleanedBeforeItIsKept`,
`TestTheSearchAsksForEverythingUnderTheDomainAndKeepsOnlyThat`,
`TestAMonitorThatWillNotAnswerIsNotAnEmptyEstate`,
`TestTheInventoryAlwaysSaysWhatItCannotShow`,
`TestAFailedSearchPrintsNoInventory`, `TestTheInventoryCountsInWords`,
`TestTheInventoryTakesADomainAndNotAnAddress`,
`TestTheMonitorKeepsOnlyThisEstate`,
`TestTheSearchForOneNameAsksForThatNameAndItsCertificates`,
`TestTheSerialComesFromTheCertificateAndAPrecertificateIsTheSame`,
`TestAnAnswerWithACertificateThisCannotReadIsNoAnswer`,
`TestAKeptAnswerIsHandedOutUntilItIsDue`,
`TestTheLastGoodAnswerStandsInForADayAndSaysItsAge`,
`TestAFailureIsNotKept`, `TestCallersOnAColdEntryShareOneRequest`,
`TestAWildcardIsNeverAHostToResolve`, `TestWhatEachSourceDroppedIsKeptApart`,
`TestASourceThatFailedIsANonZeroExit`,
`TestAnInstallationWithAResolverReadsTheRecords`,
`TestTheServiceSaysWhatEachNameIsDoing`,
`TestAnAnswerIsMatchedToItsNameWhateverTheSpelling`,
`TestNoListIsNotAnEmptyList`, `TestAFileThatIsNotAListIsRefused`,
`TestAListIsNeverKeptForTheNextCaller`,
`TestTheReportSaysWhatTheListContributed`,
`TestTheNamesGivenComeFromTheFlagAndTheFile`,
`TestEveryFieldThePageOffersIsSent`, `TestAnInventoryIsNotOfAnAddress`

### N13 — A question about a zone is authorised by the zone, and asks nobody else

*Enforced in:* `internal/mailscan`, `internal/spf`, `internal/mtasts`,
`internal/policy.GradeMail`, `internal/policy.MailStandingLimits`,
`internal/httpapi.New`, `cmd/porch-scan.mailScanner`, `cmd/porch-scan.runMail`,
`internal/display.Mark`, `cmd/porch-scan.printRecord`

*Guarded by:* `TestOnlyTheMailCheckTakesSelectors`,
`TestTheMailCheckLooksUnderTheSelectorsTheCallerNamed`,
`TestTheSelectorFieldGoesOnlyToTheMailCheck`,
`TestANoteThatAsksForASelectorSaysWhereToFindOne`,
`TestAnExternalDestinationIsAskedWhetherItAgreed`,
`TestWhereTheReportsGoIsReadAndTheOutsideOnesAreAsked`,
`TestAResolverThatWillNotAnswerIsNotARefusal`, `TestOneVendorIsAskedOnce`,
`TestTheReportAddressesArePrintedOnlyWhenAskedFor`,
`TestTheAddressesCanBeDroppedWithoutTheFinding`,
`TestADestinationWithNoAddressStillNamesItsDomain`,
`TestWhereTheReportsGoReachesBothFacesOfTheReport`,
`TestTheTagIsReadAsThePlacesItNames`,
`TestATagNamingMoreThanAnybodyReadsIsBounded`,
`TestOnlyADMARCRecordIsAgreement`,
`TestTheRecordsReachTheirOwnerAndNobodyElse`,
`TestARecordCannotActOnTheDisplay`, `TestTheSPFLookupsThatFailAreNamed`,
`TestAWeakerSubdomainPolicyIsSaid`, `TestTheRecordsArePrintedUnderTheirRows`,
`TestTheVoidLookupFindingNamesThePolicies`, `TestNothingCanActOnTheDisplay`,
`TestAnExchangerThatIsAnAliasIsGraded`,
`TestAnAliasedExchangerReachesBothFacesOfTheReport`,
`TestTheAliasQuestionIsBoundedLikeTheExchangers`,
`TestTheScanAsksOnlyAboutTheDomainItWasGiven`,
`TestTheWalkStopsWhereAReceiverStops`,
`TestAPolicyUnderTheLimitIsWalkedInFull`,
`TestAnUnreadIncludeIsNotAVoidLookup`, `TestACancelledWalkAsksNothing`,
`TestTheTenthLookupIsFollowed`, `TestAnSPFCountThatIsALowerBoundIsSaidAsOne`,
`TestAnUnreadIncludeReachesTheReport`, `TestALowerBoundLookupCountIsSaidAsOne`,
`TestOnlyTheZoneProofAuthorisesAMailScan`,
`TestScanRefusesBeforeItAsksAnything`, `TestExclusionSurvivesTheSpelling`,
`TestScanTakesADomainAndNothingElse`, `TestScanReadsWhatTheZonePublishes`,
`TestAFailedLookupIsNotADomainWithNoPolicy`,
`TestTLSReportingIsOnlyTrueWhenTheRecordSaysSo`,
`TestOnlyARecordThatAnnouncesItselfIsDMARC`,
`TestTheDefaultPercentIsTheOneRFC7489Specifies`,
`TestAnEnormousTagDoesNotTravel`, `TestEveryReportCarriesTheMailLimit`,
`TestTheDurationIsMeasuredRatherThanAssumed`,
`TestAPolicyThatIncludesItselfStops`, `TestTheCountFollowsEveryInclude`,
`TestMoreThanTenLookupsIsOverTheLimit`, `TestTenLookupsIsNotOverTheLimit`,
`TestOnlyResolvingTermsAreCounted`,
`TestIncludesThatResolveToNothingAreCountedAsVoid`,
`TestARedirectIsCountedOnlyWhereItWouldBeFollowed`,
`TestTheIncludedDomainsAreListed`, `TestAnOverlongRecordIsBounded`,
`TestAResolverThatWillNotAnswerIsNotAMissingPolicy`,
`TestADomainThatDoesNotExistSaysSo`, `TestNoReasonDescribesTheMachine`,
`TestMailGradesWhatASpecificationCallsAnError`,
`TestMailDoesNotGradeADeliberatePosition`,
`TestTheLookupCountIsReportedBeforeItIsAFault`,
`TestOverTheLimitTheCountIsNotAlsoReportedAsFine`,
`TestNotReadIsDistinguishableFromNotPublished`,
`TestEveryMailReportCarriesTheStandingLimit`,
`TestTheMailLimitIsTheDeclaredOne`, `TestMailFindingsNameTheMailRuleSet`,
`TestTheMailExchangersAreRead`, `TestANullMXIsReadAsOne`,
`TestAHostileExchangerNameIsStripped`, `TestAnEnormousExchangerNameIsBounded`,
`TestTheNameRendererBoundsWhatItIsGiven`, `TestTheRootNameIsReadableAsItself`,
`TestADANERecordIsReadWithItsDataAndItsValidation`,
`TestTheAssociationDataIsCopiedOutOfTheReply`,
`TestAnEndEntityRecordMatchesTheLeafWhateverItsNameAndDates`,
`TestAnEndEntityRecordForAnotherKeyDoesNotMatch`,
`TestATrustAnchorRecordNeedsTheLeafToChainAndNameTheExchanger`,
`TestATrustAnchorThatWasNotPresentedIsNotFound`,
`TestATrustAnchorChainIsNotHeldToAKeyUsageTheRFCDoesNotAsk`,
`TestABareAnchorKeyNobodyPresentedIsUndetermined`,
`TestAnExpiredAnchorIsUndetermined`,
`TestAnExpiredLeafUnderAnAnchorDoesNotMatch`,
`TestRecordsASenderDoesNotUseForSMTPAreNotUsable`,
`TestEveryMatchingTypeMatches`, `TestOneMatchingRecordAmongSeveralIsEnough`,
`TestWithoutACertificateNothingIsEstablished`,
`TestADANERecordIsCheckedAgainstWhatItsExchangerPresented`,
`TestTheStatesBeforeACertificateAreSaidAsThemselves`,
`TestNoBindingIsClaimedWhereNothingWasChecked`,
`TestTheReportsDANEWordsAreTheCheckersWords`,
`TestAValidatedBindingThatDoesNotHoldIsGraded`,
`TestABindingNotReportedValidatedIsNamedAndNotGraded`,
`TestWhatNoSenderUsesAndWhatWasNotEstablishedAreNotGraded`,
`TestAMatchIsSaidWithWhetherItValidated`,
`TestTheMailPathSaysWhetherTheBindingsWereChecked`,
`TestEachDANEBindingIsARowInThePagesWords`,
`TestThePageReadsTheDANEFieldsTheAPISends`,
`TestANameWithNoMXIsNotANameThatDoesNotExist`, `TestAShortMailRecordIsRefused`,
`TestDANEIsAskedOnlyBeneathTheExchangersTheDomainNamed`,
`TestANullMXEndsTheQuestionsAboutDelivery`,
`TestAnAddressIsAcceptedAndTheLocalPartIsDropped`,
`TestAMailAddressIsAcceptedAsItsDomain`,
`TestThePageSendsOnlyTheDomainOfAnAddress`,
`TestAnUnusableEHLONameIsRefusedAtStart`,
`TestTheEHLONameIsCheckedAndReachesTheService`,
`TestAnUnusableEHLONameStopsTheCommand`, `TestTheEHLONameReachesTheMailCheck`,
`TestTheAddressIsSplitWhereTheDomainBegins`,
`TestTheMailPathIsDescribedAndNeverGraded`,
`TestAnAnnouncedMTASTSPolicyIsNotAReadOne`,
`TestTheThreeDANEStatesAreKeptApart`,
`TestNothingIsLookedUnderWithoutASelector`, `TestAKeyIsReadWithItsSize`,
`TestAKeyBelowTheFloorIsWeak`, `TestAnEmptyKeyIsRevokedRatherThanBroken`,
`TestATestingKeyIsSeen`, `TestOnlyARecordThatAnnouncesItselfIsAKey`,
`TestAFailedLookupIsNotAnAbsentKey`, `TestWhereASelectorCameFromIsKept`,
`TestEveryDocumentedSelectorNamesItsProvider`,
`TestMigadusSelectorsAreDocumented`, `TestASelectorIsAskedAboutOnce`,
`TestTheSelectorListIsBounded`, `TestTheNameAskedAboutIsWhereAKeyLives`,
`TestASelectorThatHeldNothingIsNotDescribed`,
`TestAReportSaysWhichSelectorsWereTried`,
`TestAnAbsenceMeansDifferentThingsByWhoNamedTheSelector`,
`TestOnlyTheKeySizeIsGraded`, `TestARecordReachedThroughACNAMEIsRead`,
`TestARecordForAnUnrelatedNameIsStillSkipped`, `TestACNAMELoopEnds`,
`TestTheOnlyAddressAskedForIsTheOneRFC8461Names`, `TestThePolicyIsRead`,
`TestOnlyTheThreeModesAreRead`, `TestAnUnknownKeyDoesNotDiscardThePolicy`,
`TestOnlyASuccessfulResponseIsAPolicy`, `TestAnEnormousBodyIsBounded`,
`TestTooManyPatternsAreSaidToBeCut`,
`TestAFileMissingWhatAPolicyNeedsIsNotAPolicy`,
`TestAnInvalidPolicyIsGradedAndNotRead`,
`TestACutPolicyIsNotComparedWithTheExchangers`,
`TestAnInvalidPolicyIsGradedWithItsReason`,
`TestCoverageIsClaimedOnlyFromAWholeList`,
`TestAFailedFetchIsNotAnAbsentPolicy`,
`TestAPolicyIsNotReadOverAnUntrustedConnection`,
`TestTheCertificateMustNameThePolicyHost`,
`TestNoReasonNamesTheInfrastructure`, `TestTheWildcardCoversOneLabel`,
`TestAPolicyWithNoPatternsCoversNothing`,
`TestAHostileNameInThePolicyIsStripped`, `TestNoProxyIsConsulted`,
`TestTheDefaultFetcherUsesTheScannersTrustStore`,
`TestThePolicyModeReachesTheReport`,
`TestATestingPolicyIsDescribedRatherThanGraded`,
`TestThePolicyIsFetchedOnlyWhereTheZoneAnnouncesOne`,
`TestADeploymentThatDoesNotReadThePolicySaysSo`,
`TestAnExchangerTheEnforcingPolicyExcludesIsFound`,
`TestAPolicyCoveringEveryExchangerIsNotAFinding`,
`TestAFailedFetchIsNotAPolicyThatNamesNoMode`,
`TestCoverageIsNotClaimedWhereTheExchangersWereNotRead`,
`TestAnEnforcingPolicyThatCoversItsMailIsStrong`,
`TestAnEnforcingPolicyThatExcludesItsOwnExchangerIsGraded`,
`TestAnUncoveredExchangerUnderTestingIsSaidAndNotGraded`,
`TestAPolicyThatNamesNoModeIsGraded`, `TestAPolicyNamingNoExchangerIsGraded`,
`TestAPolicyNobodyReadIsNotGraded`,
`TestTheCacheLifetimeIsReportedAndNotGraded`,
`TestModeNoneIsReadAsAWithdrawal`, `TestTheSTSFindingsCiteTheirDocument`,
`TestTheCommandLineReadsTheSTSPolicy`, `TestTheMTASTSRowSaysWhatWasRead`,
`TestTheServiceFetchesTheSTSPolicyOnlyWhereItRequiredProof`,
`TestTheTrustStoreReachesTheMailCheck`,
`TestNoSenderRecipientOrMessageIsEverNamed`,
`TestAnExchangerOfferingSTARTTLSIsUpgradedAndJudged`,
`TestAnExchangerWithoutSTARTTLSIsMeasuredAsNotOffering`,
`TestTheCertificateIsJudgedOnTrustAndNameSeparately`,
`TestDataBeforeEncryptionStopsTheConversation`,
`TestTheEHLONameCannotCarryACommand`, `TestTheEHLONameIsTheClientsOwn`,
`TestExchangersAreAskedOnlyWhereTheDeploymentAllows`,
`TestANullMXIsNeverContacted`, `TestTheExchangersAskedAreBounded`,
`TestWhatAnExchangerAnsweredReachesTheReport`,
`TestTheDefaultExchangerProberCarriesTheStoreAndTheName`,
`TestAnEnforcingPolicyGradesAnExchangerThatCannotSatisfyIt`,
`TestAnExchangerSatisfyingTheEnforcingPolicyIsNotAFinding`,
`TestATestingPolicyDoesNotGradeTheExchanger`,
`TestAnUncoveredExchangerIsNotGradedTwice`,
`TestAnEnforcingPolicyAndAFailingExchangerAreGradedTogether`,
`TestTheMailLimitIsTrueWhenExchangersWereContacted`,
`TestTheCommandLineAsksTheExchangersWithItsName`,
`TestEveryFlagIsReadSomewhere`

### N15 — Over plain HTTP the service answers only to an address or to localhost

*Enforced in:* `internal/httpapi.Server.GuardHost`,
`internal/httpapi.servedHost`, `cmd/porchd.run`

*Guarded by:* `TestARebindingPageIsNotAnswered`,
`TestTheHostGuardIsInFrontOfEverything`, `TestEveryRefusalCodeCanBeProduced`

### N20 — A reverse proxy is believed only where the operator named it, and only about its own request

Behind a proxy the operator named, the installation answers one name, the
operator's. The request is taken as the proxy received it, from the visitor's
address and over HTTPS or not, only where the connection comes from that
proxy's own address. So a password is still taken over HTTPS alone, and an
allowance for guessing it is still one visitor's (A1). Everybody else's headers
say nothing. A container's name is looked up again within ten seconds, because
its address may be another container's next.

*Enforced in:* `internal/httpapi.OwnName`, `internal/httpapi.Server.GuardHost`,
`cmd/porchd.run`

*Guarded by:* `TestItsOwnNameIsAnsweredThroughItsOwnProxyAlone`,
`TestTheProxysOldAddressIsNotTheProxy`,
`TestTheOwnNamesSettingsAreReadAtTheStart`,
`TestBehindAProxyEachVisitorSignsInAsThemselves`,
`TestTheHostGuardIsInFrontOfEverything`,
`TestTheGuidesProxyStepsAreWhatTheServiceReads`

### N16 — Watch checks only through the API, only while unlocked, and says nothing about what it found

Once a day, at the hour its operator chose, Watch runs the four checks,
Transport, Reach, Mail and DNS, on the names its operator chose, and SSH on
those where that was chosen apart, through the API the pages use, in the same
process, as a request from the installation's own page: proof of control, the
exclusion list, the budgets, the scan slots and the keeper all apply, and its
requests spend from a budget key of their own. It runs only while somebody has
signed in since the service started, because the key that seals what is kept is
in memory only (P6); after a restart it sends one message saying so.

Where internal mode is on it also checks each host on the operator's network
that the operator chose, host by host and off until chosen, from the network,
through the same API as a check from the network on the page, so the ranges,
the never list and the one host apply (N2, N17, N19). On each it repeats the
checks a report from the network is kept about for it, of Transport, Reach and
SSH, and no other; while internal mode is off nothing on the network is asked.
A host is offered only where a report from the network is kept about it, at
most 20 are chosen, and the choice is kept in internal mode's sealed settings,
which a change of them keeps and only the choice itself changes.

Its messages are four fixed sentences that carry counts and nothing else: no
domain, no name, no address, no finding, no verdict. A host on the network is
counted apart from the domains and never named, since the message leaves the
network to say it. They go only to channels the
operator wrote into files beside the access file, readable by the service
alone, and no page can set or read a channel. The page walks through setting
one up with the guide's own lines to copy, which ask for the token or the
password on the server; the two channels are drawn alike, each with its steps
folded beneath it. On disk beside its choice it keeps how much its last run
checked, so the page can say so after a restart, and never what it found.
What it checks is chosen name by name, from what the page is offered: each
proven domain, and the names under it that a check is kept about. The choice
is kept in the sealed domain list, a domain proven from v0.41.0 on and every
name under one start off, and a name nothing here has checked cannot be
chosen. SSH is chosen on a switch and a path of its own, offered only for a
name a report of its SSH server is kept about and off until it is turned on,
since each check of it is lines in that server's log. A host key no kept
report about the server has shown is counted as one thing to look at, though
no rule grades it, and so is each host with code in the page that no kept
report has listed there, and a certificate its authority asked to have renewed
by a time that has gone by, once for each. The page links to the guide, which says each message word for word. A Telegram bot is reached at
api.telegram.org on 443, through safedial, with no redirect followed and no
error passed on, since the bot's token is part of the address. A mail server
is reached on 465 with TLS, or on 587 with STARTTLS, whose certificate is
checked against its name; one that offers neither is sent nothing. Not on the
demonstration (N6).

*Enforced in:* `internal/watch` (`Service.Run`, `Service.run`,
`Service.check`, `Service.watchedHosts`, `Service.WatchHost`,
`Service.watchedNames`, `Service.WatchSSH`, `Service.newToHistory`, `newThings`,
`MessageFound`, `MessageQuiet`,
`Telegram.Send`, `Mail.Send`, `LoadChannels`, `readChannelFile`,
`Service.Handler`), `internal/inside` (`Settings.SetWatch`,
`Settings.Watched`, `Settings.Save`), `internal/access.Gate.Unlocked`,
`cmd/porchd` (Watch is made only where there is a gate and no demonstration),
`internal/web/assets/watch.html`, `internal/web/assets/app.js` (`readWatch`)

*Guarded by:* `TestARunAsksTheAPIAsThePageWould`,
`TestTheServiceAdmitsWhatWatchAsksAsThePagesOwn`, `TestWhatARunCountsAsNew`,
`TestAMessageSaysNothingAboutWhatItFound`,
`TestNothingRunsWhileLockedAndARestartSaysSo`, `TestWhenTheScheduleLooks`,
`TestAQuietWeekIsSaidOnceAWeek`,
`TestTheTestMessageGoesEverywhereAndIsSpaced`,
`TestTheChoiceIsKeptAndOffByDefault`,
`TestTheHandlerAnswersOnlyItsOwnPagesAndSaysNoSecret`,
`TestTelegramSendsAndNeverSaysItsToken`,
`TestATelegramFileIsReadStrictlyAndOnlyByItsOwner`,
`TestAMailFileIsReadStrictly`, `TestMailGoesOnlyOverTLS`,
`TestTheDemonstrationDoesNotWatch`,
`TestWatchExistsOnlyBehindThePasswordAndNotOnTheDemonstration`,
`TestTheGuideSaysWordForWordWhatWatchSends`,
`TestWhatWatchChecksIsChosenOnThePage`, `TestWatchChecksOnlyWhatWasChosen`,
`TestWhatWatchChecksIsChosenInsideTheSealedList`,
`TestTheNamesWatchChecksAreBounded`,
`TestTheWatchScriptShowsNoSecretAndKeepsNothing`,
`TestWatchWalksThroughSettingAChannelUpWithTheGuidesLines`,
`TestARestartRemembersHowMuchARunCheckedAndNotWhatItFound`,
`TestAfterARestartWatchSaysHowMuchItCheckedAndNotWhatItFound`,
`TestWatchChecksAHostOnYourNetworkOnlyWhereChosen`,
`TestWatchAsksAHostOnYourNetworkAsThePageAsksIt`,
`TestAHostOnYourNetworkIsComparedWithYourNetworkAndNeverNamed`,
`TestARestartRemembersHowManyHostsWereCheckedAndNotWhich`,
`TestAHostOnYourNetworkIsChosenOnlyFromThisPage`,
`TestTheHostsWatchChecksAreKeptSealedAndBounded`,
`TestWatchOffersHostsOnYourNetworkApart`,
`TestSSHIsWatchedOnlyWhereItWasChosenApart`,
`TestAHostKeyNoReportHasShownIsSomethingToLookAt`,
`TestTheReportsReadForAHostKeyAreBounded`,
`TestASilentResolverIsNotAnSSHServerThatStopped`,
`TestSSHIsChosenOnAPathOfItsOwn`, `TestNewCodeInThePageIsSomethingToLookAt`,
`TestTheNamesWhoseSSHIsWatchedAreKeptApart`,
`TestSSHHasASwitchOfItsOwnOnThePage`

### N17 — The never list is fixed in the binary and no setting reaches it

Internal mode's dialer, `safedial.Inside`, refuses the never list whatever
ranges it is given: this server itself, link-local addresses and the cloud
metadata services (169.254.169.254, fd00:ec2::254, 100.100.100.200), and
what is not a host. The list is compiled in, and Inside has no field that
reaches it. Beyond it, Inside reaches only private addresses (RFC 1918,
RFC 6598, RFC 4193), inside the operator's ranges, on a network this machine
is directly connected to, never this machine's own address or a network's
own or broadcast address, and only on the ports a check names. A name is
answered by the operator's resolver or not at all; each address it resolves
to is checked, and the checked address is what is dialled.

*Enforced in:* `internal/safedial` (`inside.go`: `insideNever`, `admitInside`,
`Inside.DialContext`)

*Guarded by:* `TestTheNeverListIsRefusedWhateverTheRangesSay`,
`TestInsideReachesOnlyItsRanges`,
`TestInsideReachesOnlyDirectlyConnectedNetworks`,
`TestInsideRefusesWhatItWasNotGiven`, `TestInsideDialsTheAddressItChecked`,
`TestInsideNeverReachesThisServerOverTheNetwork`, `FuzzAdmitInside`

### N18 — What internal mode may reach changes only with the password and a fresh code

Turning internal mode on, and every change to its ranges, its resolver or
its certificate authority, takes a live session on this installation's own
page, the second factor turned on, the password, and a code the second
factor accepts now and has never accepted before. A session alone is never
enough, however new: what changes is what this machine may reach inside the
operator's network. The settings are read and checked before the code is
asked for, so a refused setting spends no code. Wrong answers count against
the session as they do in "Confirm it's you", and the fifth ends it.
Turning the mode off takes the session alone. The settings are one file,
sealed under the data key and moved aside with the rest when the password is
reset. They are changed on This installation, which draws them from what the
installation answers and keeps nothing in the browser; the page is shown the
certificate authority's subject, fingerprint and date and never the
certificate, and a change keeps the saved one without sending it. The
private networks this machine sits on are offered there to the operator
alone, with a word where it runs in a container, and the never list is
printed as the dialer holds it (N17). The code is typed into the same six
boxes as at sign-in, and only Save sends it: a change to what this machine
may reach is never sent by a sixth digit, as a sign-in is.

*Enforced in:* `internal/access.Gate.ConfirmChange`, `internal/inside`
(`Settings.Handler`), `cmd/porchd` (`sealed`),
`internal/web/assets/installation.html`, `internal/web/assets/app.js`
(`readInternal`, `internalRequest`)

*Guarded by:* `TestAChangeNeedsThePasswordAndAFreshCode`,
`TestNoSecondFactorNoChange`, `TestWrongAnswersToAChangeEndTheSession`,
`TestAChangeIsSavedOnlyWithThePasswordAndACode`,
`TestNoSecondFactorNoInternalMode`, `TestTurningOffNeedsOnlyTheSession`,
`TestTheSettingsAreSealed`, `TestANewPasswordMovesWhatTheOldOneKeptAside`,
`TestInternalModeExistsOnlyBehindThePasswordAndNotOnTheDemonstration`,
`TestAChangeKeepsTheAuthorityWithoutSendingIt`,
`TestThePageIsOfferedTheNetworksThisMachineSitsOn`,
`TestThePageNamesTheNeverListTheDialerHolds`,
`TestTheSettingsPageAsksTheInstallationAndKeepsNothing`,
`TestACodeFromTheAppIsSentByItsSixthDigit`,
`TestThePageIsToldWhenItRunsInAContainer`,
`TestTheOfferedNetworksSayWhenPorchRunsInAContainer`

### N19 — A check from your network names one host, and no range is ever walked

A check asked from the operator's own network names one host, by address or
by name. A range is refused as one before internal mode is asked anything,
and nothing is dialled. A name is asked of the operator's resolver alone, and
the check connects to the first address it gives that internal mode may
reach: one address, fixed before anything is sent, so the range the report
names is the one that admitted the connection. A redirect to another name
is not followed from the network, and Reach asks neither the other form of
the name nor its IPv6 addresses: each would be a host the operator did not
name.

*Enforced in:* `internal/httpapi` (`parseInsideTarget`), `internal/inside`
(`Settings.Locate`), `internal/scan.Scanner.ScanInside`, which hands the
prober the located address as the only one the name has, and
`internal/webscan.Scanner.ScanInside`, whose reach refuses every other name

*Guarded by:* `TestACheckFromYourNetworkAsksOneHost`,
`TestATLSCheckFromYourNetworkConnectsOnlyToTheAddressGiven`,
`TestAReachCheckFromYourNetworkConnectsOnlyToTheAddressGiven`,
`TestAnAddressIsLocatedOnlyWhereInternalModeMayReach`,
`TestANameIsAskedOfTheOperatorsResolverAlone`

## Input

### N21 — A name made up to pass for a domain is asked of the resolver alone, and is never taken for the operator's

`internal/lookalike` makes names by fixed rules from a domain this copy was shown
control of, bounded at 600, and asks the resolver which are delegated and which
can take mail. Nothing connects to one. None goes into the inventory, which
invents no name; none is graded, kept, or watched; and a name the resolver did not
answer for is said to be that and never to be free (R4).

*Enforced in:* `internal/lookalike`, `internal/httpapi.Server.handleLookalikes`,
`internal/httpapi.Server.proven`, `cmd/porch-scan.runLookalikes`

*Guarded by:* `TestTheNamesAreMadeByTheRules`,
`TestALabelIsEncodedAsTheStandardEncodesIt`, `TestTheDomainANameIsUnder`,
`TestWhoHoldsANameAndWhetherItTakesMail`,
`TestANameTheResolverDidNotAnswerForIsNotFree`,
`TestNothingButTheResolverIsAsked`,
`TestLookalikesAreOnlyLookedForForAProvenDomain`,
`TestTheInstallationsResolverIsTheOneAsked`,
`TestLookalikesAreDrawnInBothFaces`

### N14 — The organisation promises once, and a product may only promise more narrowly

The organisation's undertakings are written once, in denyfirst/site since
v0.37.0, and shown at denyfirst.dev/privacy. Porch's pages link to them and
carry only Porch's own, each named for Porch so that none can be taken for
one of the organisation's; the test there that keeps every product's name
out of the organisation's list is the other half of this.

*Guarded by:* `TestPorchsPrivacyPageCarriesItsPromises`,
`TestEachProductsUndertakingsAreNamedForIt`,
`TestEveryUndertakingCanBeCheckedAndIsNamed`,
`TestTheUndertakingsAreNotCopiedIntoAnyPage`,
`TestThePrivacyPageSaysWhichSourcesAreAsked`,
`TestThePrivacyPageSaysWhatACheckFromYourNetworkDoes`,
`TestThePagesAreToldWhatThisInstallationAsks`

### I1 — One implementation of target parsing

*Enforced in:* `internal/scan.SplitTarget`

*Guarded by:* `TestSplitTarget`, `TestSplitTargetRejectsMalformedInput`

### I2 — Interior control characters are refused

*Enforced in:* `internal/scan.SplitTarget`

*Guarded by:* `TestSplitTargetRejectsMalformedInput`

### I3 — Error messages describe the rule, never repeat the input

*Enforced in:* `internal/httpapi`, in every `writeError` call

*Guarded by:* `TestErrorsDoNotEchoInput`

### I4 — Request bodies are capped before parsing

*Enforced in:* `internal/httpapi`, `http.MaxBytesReader` ahead of the decoder

*Guarded by:* `TestBodySizeLimit`

### I5 — Unknown JSON fields are refused

*Enforced in:* `internal/httpapi`, `Decoder.DisallowUnknownFields`

*Guarded by:* `TestRejectsMalformedBodies`

### I6 — Error messages do not describe this machine

*Enforced in:* `internal/tlsprobe.classifyHandshakeError`,
`internal/tlsprobe.legacyReason`, `internal/webprobe.classifyProbeError`

*Guarded by:* `TestHandshakeErrorsCarryNoInfrastructure`,
`TestReportFromAFailedProbeNamesNoAddress`,
`TestAFailedHopNamesNoInfrastructure`,
`TestAPolicyRefusalIsRecognisedWhateverItSays`,
`TestNoLegacyReasonNamesTheMachine`

### I7 — One host has one spelling

*Enforced in:* `internal/scan.canonicalHost`, `internal/httpapi.foldHost`

*Guarded by:* `TestSplitTargetFoldsSpelling`, `TestSplitTargetFoldsAddresses`,
`TestHostWithATrailingEmptyLabelIsRefused`, `TestFoldingIsStable`,
`TestTargetLimiterIgnoresSpelling`, `TestSpellingCannotBuyExtraScansOfOneHost`,
`FuzzSplitTarget`

### I8 — A DKIM selector is a DNS name, and a bound counts what it bounds

*Enforced in:* `internal/dkim.CheckSelector`, `internal/httpapi.handleScan`,
`cmd/porch-scan.checkSelectors`, `internal/web/assets/app.js`

*Guarded by:* `TestASelectorIsADNSName`,
`TestASelectorIsADNSNameAndCountsAsOne`,
`TestTheSelectorsAnOperatorNamesAreCheckedBeforeAnythingIsAsked`

## Availability

### A1 — Rate limiting is per client and cannot be chosen by the client

*Enforced in:* `internal/httpapi`, `clientKey` and `limiter`

*Guarded by:* `TestRateLimitIsPerClient`, `TestIPv6IsLimitedPerPrefix`,
`TestForwardedHeaderIgnoredWithoutTrustedProxy`,
`TestForwardedHeaderIsIgnoredFromUndeclaredNetworks`,
`TestForwardedHeaderIsReadFromDeclaredNetworks`,
`TestForwardedForReadsTheProxyLineNotTheClients`

### A2 — The rate limiter's memory is bounded

*Enforced in:* `internal/httpapi`, `limiter.maxKeys` and `limiter.sweepLocked`

*Guarded by:* `TestLimiterMemoryIsBounded`, `TestLimiterSweepsIdleClients`

### A3 — Concurrent scans are capped

*Enforced in:* `internal/httpapi`, `semaphore`

*Guarded by:* `TestConcurrencyLimit`

### A4 — Every endpoint has a budget

*Enforced in:* `internal/httpapi.Server.readLimited`

*Guarded by:* `TestReadEndpointsAreLimited`

### A5 — A full limiter does not become a lock

*Enforced in:* `internal/httpapi.limiter.makeRoomLocked`,
`internal/httpapi.clientKey`

*Guarded by:* `TestFullLimiterStillAdmitsNewClients`,
`TestForgedForwardedForCannotMakeNewKeys`,
`TestForwardedForReadsTheProxyLineNotTheClients`

### A6 — A refusal is cheap, not free, so a refusal is limited too

*Enforced in:* `internal/httpapi.Server.handleScan`, the read limiter at the
top

*Guarded by:* `TestCrossSiteRequestsAreRefused`,
`TestRefusalsBeforeTheScanAreLimited`, `TestReadAndScanBudgetsAreSeparate`,
`TestPollingReadsDoesNotSpendTheScanAllowance`,
`TestACrossSiteRefusalDoesNotSpendTheVisitorsScanBudget`

### A7 — Every reason a request can be refused is counted, and a counted reason can occur

*Enforced in:* `internal/httpapi.Server.refuse`,
`internal/tlsprobe.Report.BlockedDestination`,
`internal/webprobe.Report.BlockedDestination`

*Guarded by:* `TestEveryRefusalCodeCanBeProduced`,
`TestEveryCodeThisPackageRefusesWithIsCounted`,
`TestOnlyKnownRefusalCodesAreCounted`,
`TestANameThatResolvesOnlyWhereWeWillNotGoIsRecordedAsBlocked`,
`TestTheWebEndpointCountsABlockedDestination`,
`TestANameReachedOnOnePortIsNotABlockedDestination`,
`TestNoHopsIsNotABlockedDestination`,
`TestOnlyAPolicyRefusalSetsTheBlockedFlag`

### A8 — The per-target table regenerates faster than this service can spend it

*Enforced in:* `internal/httpapi.targetKeyBits`

*Guarded by:* `TestTargetTableOutrunsTheService`

### A9 — A shared limit does not answer questions about other people

*Enforced in:* `internal/httpapi.targetBurstMin`,
`internal/httpapi.targetLimiter.burstFor`

*Guarded by:* `TestSecretBurstBlursAProbeFromOutside`,
`TestSustainedTargetRateDoesNotDependOnTheBurst`,
`TestBurstStaysWithinItsBounds`,
`TestBurstIsStablePerBucketAndSecretPerProcess`

## Privacy

### P1 — Nothing about a request is recorded

*Enforced by:* the absence of logging in `internal/httpapi`, and
`httpapi.SilentErrorLog` passed to `http.Server.ErrorLog`

*Guarded by:* `TestNothingIsLogged`, `TestClientAddressesAreForgotten`,
`TestAnIdleClientIsForgottenWithoutAnotherRequest`,
`TestAnIdleTargetIsForgottenWithoutAnotherScan`,
`TestTheTimerSweepsEvenJustAfterARequestDid`,
`TestTheTargetTimerSweepsEvenJustAfterAScanDid`,
`TestAResultNotKeptIsSaidWithoutTheTarget`, `TestNotKeptKeepsOnlyTheReason`,
`TestThePlainResultsStoreIsGone`, `TestASelfHostedCopySaysWhatItDoes`,
`TestTheSelfHostedPrivacyPageFollowsTheConfiguration`,
`TestTheSelfHostedPageStatesTheRealRetentionPeriod`,
`TestTheDemonstrationKeepsItsOwnPrivacyPage`

### P2 — The target travels in a request body, not a URL

*Enforced in:* `internal/httpapi`, `POST /api/v1/scan` only

*Guarded by:* `TestMethodAndPathRouting`

### P3 — Responses are never cached

*Enforced in:* `internal/httpapi.setSecurityHeaders`, `Cache-Control: no-store`

*Guarded by:* `TestSecurityHeadersOnEveryResponse`

### P4 — Session resumption is not offered

*Enforced in:* `cmd/porchd` — `SessionTicketsDisabled`

### P5 — No plaintext listener exists

*Enforced in:* nftables, which opens 443 and nothing else; `porchd` binds one
listener

*Guarded by:* `TestHeadersOnEveryResponse`

### P6 — Every installation is behind a password, shows nothing to whoever cannot sign in, and what it keeps is sealed by the password

`porchd` does not start without `-access-file`, on loopback or anywhere else:
loopback is reached by another user on the machine, another container, or a
web application with an SSRF in it, so where a service listens says nothing
about who calls it. There is no plain store beside the sealed one. The
demonstration is public by design and keeps nothing to seal.

*Enforced in:* `internal/access`, `internal/vault`, `cmd/porchd.prepareAccess`,
`cmd/porchd.retireSealed`, `cmd/porchd.run`, `cmd/porchd.passwordRequired`,
`cmd/porchd.removedFlags`, `internal/httpapi.Server.operatorOnly`,
`internal/web.Configure`, `internal/web.PublicPaths`

*Guarded by:* `TestNothingIsReachableWithoutSigningIn`,
`TestTheRightPasswordOpensASession`, `TestASessionEnds`,
`TestChangingThePasswordEndsOtherSessions`, `TestGuessingIsLimited`,
`TestASignInAllowanceIsPerIPv6Network`,
`TestAFullSignInTableRefusesRatherThanForgets`,
`TestAnotherSiteCannotUseTheSessionEndpoints`, `TestTheSessionTableIsBounded`,
`TestOnlyThePasswordOpensTheKey`, `TestThePasswordAndTheKeyAreNotOnDisk`,
`TestAnAlteredFileDoesNotOpen`, `TestAnAccessFileIsNeverReplacedByCreate`,
`TestChangingThePasswordKeepsTheKey`, `TestTheWorkFactorIsOWASPs`,
`TestAMissingAccessFileWaitsForASetupCodeSaidOnce`,
`TestTheSetupCodeSetsTheFirstPasswordOnce`, `TestASetupCodeExpires`,
`TestAnInstallationWithAPasswordIsNotSetUpAgain`,
`TestAnUnwritableFolderIsSaidAtStart`,
`TestTheSetupPageAsksForTheCodeAndThePassword`,
`TestTheConfirmPageAsksForACodeOrThePassword`,
`TestConfirmingMakesASessionFreshAndFiveWrongAnswersEndIt`,
`TestTheGateIsInFrontOfEverything`,
`TestTheSignInPageShowsNothingBehindTheGate`,
`TestOnlyTheSignInPageAndWhatItNeedsArePublic`,
`TestEveryPageBehindAPasswordOffersAWayOut`,
`TestTheSessionScriptDoesOnlyThat`,
`TestAFileSealedAtALowerWorkFactorIsRefused`, `TestAPublicPathIsExact`,
`TestAPasswordChangeNeedsALiveSession`, `TestOnlyThisPageMaySignIn`,
`TestTheSessionCookieCannotBePlantedByANeighbour`,
`TestAKeptReportComesBackWhole`, `TestNothingOnDiskIsReadable`,
`TestWithoutTheKeyNothingIsKeptOrRead`,
`TestAReportMovedToAnotherNameDoesNotOpen`,
`TestDeleteRemovesTheReportAndOnlyIt`, `TestTheHistoryIsNewestFirstAndBounded`,
`TestTheHandlerListsOpensAndDeletes`, `TestEveryReportAnsweredIsKeptWhole`,
`TestTheHistoryExistsOnlyBehindThePassword`,
`TestHistoryBehindAPasswordListsOpensAndDeletes`, `TestTheSealBindsTheName`,
`TestOnlyThisPackagesNamesAreNames`,
`TestAFileNameSaysNothingAndADateIsOnlyADate`,
`TestAReportNotKeptIsStillAnswered`,
`TestAKeptReportIsListedUnderTheNameAsTyped`,
`TestAPasswordIsTakenOnlyOverAPrivateTransport`,
`TestAServiceWithoutAPasswordIsRefusedWhereverItListens`,
`TestThePlainResultsFlagsAreRefusedWithTheirReason`,
`TestEveryShippedConfigurationCarriesAPassword`,
`TestTheDomainListAddsListsAndRemoves`, `TestOnlyADomainIsAdded`,
`TestTheDomainListIsSealed`, `TestTheDomainListIsBounded`,
`TestTheDomainHandler`, `TestDomainsBehindAPasswordKeepsAListAndAsksEachOne`,
`TestANewPasswordMovesWhatTheOldOneKeptAside`,
`TestWhatTheListCannotShowIsCountedAndNeverTrimmed`,
`TestTheSessionScriptRecoversAndSignsOutOnlyOnSuccess`,
`TestASignInAddressIsForgottenOnceItsAllowanceRefills`,
`TestThePrivacyPageSaysWhatIsKept`

### P7 — The demonstration counts visits by day as words and numbers, never as visitors

The demonstration keeps a year of figures by day: how many checks ran, how
many pages a browser opened, and where those visits came from as one word
from a fixed list. The address, the browser and the referring page are read
to choose the word and dropped. Crawlers, link previews, monitors, prefetches
and anything but a page a browser opened are not counted. The days are
written to the stats file for the operator and are never served. An
installation keeps no days and counts no visits.

*Enforced in:* `internal/httpapi.Server.KeepDays`,
`internal/httpapi.Server.CountVisits`, `internal/httpapi.visitSource`,
`internal/httpapi.refererSource`, `internal/httpapi.restoreDays`,
`internal/httpapi.counters.publicSnapshot`, `cmd/porchd.run` (only when
`demo.Enabled`)

*Guarded by:* `TestADayIsKeptOnlyWhereDaysAreKept`,
`TestDaysAreNeverPublished`,
`TestAVisitIsCountedOnlyForAPageABrowserOpened`,
`TestAVisitIsCountedUnderOneWordForWhereItCameFrom`,
`TestNothingAboutAVisitorIsKept`, `TestRestoreKeepsOnlyDaysThisBuildWouldWrite`,
`TestAYearOfDaysIsKept`, `TestAClockPutBackKeepsTheDaysInOrder`,
`TestSnapshotsThatDifferInADayAreNotEqual`, `TestOnlyKnownSourcesAreCounted`,
`TestThePrivacyPageNamesEveryWordAVisitIsCountedUnder`,
`TestThePrivacyPageSaysTheDaysAreNotPublished`,
`TestThePrivacyPageDescribesEveryPublishedFigure`

### P8 — A signed report is made from what was kept, says what its signature shows, and claims no standard is met

A page asks for one by the names of kept reports and sends nothing else, so
nothing is signed that did not come out of a check here. One document is about
one name, checked from one place, with one report of each graded check. The key
is the installation's own, made with the first signed report, sealed under the
data key, and handed out in no form but its public half; a file that is there
and does not open is refused and never replaced, since a new key in its place
would make every earlier report look like another installation's, with nothing
said. It signs in a namespace of its own, so no signature on a report can be
shown as one on a release. A request from another site makes nothing.

The document says what the signature shows, and that it shows neither when the
report was made nor that the program was not altered. Each finding names the
requirements it touches, from one table, and the document says that this is
neither a statement that one is not met nor, where one is not listed, that it
is. What a kept report holds is written as text, marked as it is anywhere else
(R10), and the file asks nobody for anything when it is opened.

*Enforced in:* `internal/audit`, `internal/vault.Signing`,
`internal/sshsig.Sign`, `internal/policy/requirements.go`, `cmd/porchd.run`,
`cmd/porchd.retireSealed`, `internal/web/assets/app.js` (`reportKept`,
`signedLink`)

*Guarded by:* `TestEachFileOfASignedReportIsSignedOnItsOwn`,
`TestTheDataNumbersFindingsAndNamesWhatTheyTouch`,
`TestThePageSaysWhatWasFoundAndWhatWasNot`,
`TestASignedReportClaimsNoMoreThanItShows`,
`TestNothingFromAReportActsOnThePage`, `TestThePageAsksNobodyForAnything`,
`TestOneDocumentIsAboutOneSubject`,
`TestAReportFromBeforeNotesHadAKindIsRead`,
`TestARuleFromAnotherBuildTouchesNothing`,
`TestAFindingOnAPortIsPutRightByName`,
`TestADocumentHoldsEveryGradedCheckUnderItsName`,
`TestASignedReportIsMadeFromWhatWasKept`,
`TestTheKeyIsShownAndNotMadeByLooking`,
`TestARequestThatComesToNothingMakesNoKey`,
`TestWhyNothingWasSignedIsSaidInWordsOfOurOwn`,
`TestMoreReportsThanChecksOpensNone`,
`TestTheSigningKeyIsMadeOnceAndKept`, `TestTheSigningKeyIsSealedOnDisk`,
`TestWithoutTheDataKeyNothingSigns`,
`TestASigningKeyThatDoesNotOpenIsNeverReplaced`,
`TestASigningKeyThatCannotBeReadIsNotMissing`,
`TestAKeyThatCannotBeKeptSignsNothing`,
`TestASignatureMadeHereVerifiesAndNothingElseDoes`,
`TestOnlyAWholeKeyAndANamedPurposeSign`, `TestOpenSSHAcceptsWhatIsSignedHere`,
`TestEveryRuleSaysWhichRequirementsItTouches`,
`TestRequirementsAreNamedOnceAndInOrder`,
`TestARequirementIsNumberedAsItsDocumentNumbersIt`,
`TestASignedReportExistsOnlyBehindThePasswordAndNotOnTheDemonstration`,
`TestASignedReportIsOfferedForWhatIsKeptAndSendsNothing`

## Correctness of the report

### R1 — Verdicts come from the policy package and name their version

*Enforced in:* `internal/policy`; `tlsprobe` and `certinfo` only measure

*Guarded by:* `TestGradeCipherDelegatesToPolicy`, `TestReportNamesThePolicy`

### R2 — Every verdict cites a document, and the document is the current one

*Enforced in:* `internal/policy`, every rule carries `References`

*Guarded by:* `TestEveryFindingCitesASource`,
`TestEveryCertificateFindingCitesASource`

### R3 — What could not be measured is stated

*Enforced in:* `internal/tlsprobe`, the `Notes` field

*Guarded by:* `TestSupportedVersionsCarryTheCoverageNote`,
`TestDescribeTransparencySeparatesTheFourSituations`,
`TestEveryNoteInAReportCarriesAKind`, `TestAReportSaysItMeasuredOneHop`,
`TestAReportThatReachedNothingClaimsNoHop`,
`TestAReportNamesTheAddressesItReached`,
`TestAScanThatReachedTwoMachinesSaysSo`,
`TestTheAddressesReachedAreRecordedOnceEach`,
`TestEveryRegistryTLS13SuiteIsAskedAlone`,
`TestTheTLS13SuitesAServerAcceptsAreListedAndGraded`,
`TestASilentTLS13SuiteLeavesTheListIncomplete`,
`TestWithoutCalibrationOnlyTheNegotiatedSuiteIsListed`,
`TestAGoServerIsEnumeratedAtTLS13`,
`TestAProbeListsEveryTLS13SuiteTheServerAccepts`,
`TestAProbeSaysWhyTheTLS13SuitesWereNotEnumerated`,
`TestATLS13HelloNamesTLS13AndCarriesAKeyShare`,
`TestAnOrdinaryHelloDoesNotClaimTLS13`,
`TestTheVersionSupportedVersionsNamesIsRead`,
`TestAnExtensionBlockThatDoesNotAddUpLeavesTheLegacyVersion`,
`TestExtensionsPastTheBoundAreNotRead`,
`TestAddressesThatAnswerDifferentlyAreSaidToWithWhatEachAnswered`,
`TestEachAddressIsDialledAsItselfThroughTheDialler`,
`TestAddressesThatAnswerAlikeAreSaidToAnswerAlike`,
`TestAnAddressThatDoesNotAnswerIsNotEstablished`,
`TestTheAddressesAskedAreCappedAndTheReportSaysSo`,
`TestOneAddressAsksNothingMore`, `TestAnAddressListedTwiceIsAskedOnce`,
`TestCandidatesAreTheAddressesDialContextWouldTry`,
`TestAVersionAloneIsADifference`, `TestEachAddressIsARowInThePagesWords`,
`TestOneAddressPrintsNoAddressSection`,
`TestThePageReadsTheAddressFieldsTheAPISends`,
`TestTheReportSaysWhoseRootStoreDecided`

### R3a — The authority is asked about a certificate only for a name the scan may reach, and the claim about revocation is made where the answer is known

*Enforced in:* `policy.GradeStapling`, in the notes;
`internal/scan.Scanner.askRenewal`, which asks when to renew only about a
certificate a public root vouches for, and `internal/renewal`, which asks a
fixed list of authorities and nobody an answer names

*Guarded by:* `TestNoAuthorityIsAskedOnAnyStapleOutcome`,
`TestTheAuthorityIsAskedWhenToRenewWhatItVouchesFor`,
`TestTheAuthorityIsAskedWhereItSaysItAnswers`,
`TestAnAnswerThatIsNoWindowIsNotOne`,
`TestNobodyIsAskedWhereThereIsNothingToAsk`,
`TestTheServicesAreReachedThroughTheGuard`,
`TestACertificateOverdueForRenewalIsSomethingToLookAt`,
`TestThisPackageClaimsNothingAboutRevocation`,
`TestEveryScanAsksTheMonitorAndTheAuthority`,
`TestWhatAServiceAsksBeyondTheHandshake`,
`TestARemovedFlagIsRefusedWithItsReason`,
`TestAScanGivenAResponderAsksItAndReportsWhatItVerified`,
`TestAScanGivenNoResponderAsksNone`,
`TestTheRequestAsksAboutWhatARealResponderAnswered`,
`TestARequestNeedsTheCertificateAndItsIssuer`,
`TestARealResponderAnswerIsVerifiedAndRead`,
`TestAnAnswerThatDoesNotVerifyEstablishesNothing`,
`TestARedirectFromAResponderIsNotFollowed`, `TestAnOversizedAnswerIsRefused`,
`TestWhatIsAskedIsBounded`, `TestCredentialsInAResponderAddressAreStripped`,
`TestTheDefaultDiallerRefusesPrivateResponders`,
`TestAResponderAskedDirectlyThatSaysRevokedIsGraded`,
`TestARevocationSaidThreeWaysIsOneFinding`,
`TestAResponderAnswerOfUnknownOrGoodIsSaidAsItIs`,
`TestAQueryThatEstablishedNothingIsSaidAndAScanThatDidNotAskIsUnchanged`

### R3b — A stapled response is read, and what reading it cannot settle is said

*Enforced in:* `internal/ocsp.Check`, `internal/policy.GradeStapling`,
`internal/scan.issuerOf`, `internal/web/assets/app.js` (`revocationText`)

*Guarded by:* `TestAGoodResponseIsRead`, `TestARevokedCertificateIsReported`,
`TestAnUnknownStatusIsNotGood`,
`TestAResponseAboutAnotherCertificateIsRefused`,
`TestAResponseFromAnotherAuthorityIsRefused`, `TestAnExpiredResponseIsRefused`,
`TestAResponseFromTheFutureIsRefused`, `TestAResponseSignedByNobodyIsRefused`,
`TestADelegatedResponderIsAccepted`,
`TestACertificateCannotVouchForItselfWithoutTheDelegation`,
`TestAResponderFromAnotherAuthorityIsRefused`,
`TestAnUnsuccessfulResponseIsNotAStatus`,
`TestWithoutTheIssuerNothingIsClaimed`, `TestRubbishIsRefusedWithoutPanicking`,
`TestAnUnknownResponseTypeIsRefused`,
`TestTheStapledNoteSaysWhichOfTheThreeHappened`,
`TestTheShapesRealRespondersEmit`, `TestTheRightEntryIsFoundAmongSeveral`,
`TestRealResponsesFromRealAuthorities`,
`TestTheFixturesCoverBothSigningArrangements`,
`TestTheIssuerIsFoundWhereverItSitsInTheChain`,
`TestTheRevocationLineSaysWhetherTheResponseWasVerified`, `FuzzCheck`

### R3c — Transparency receipts are counted, checked against a list that names its date, and compared with Chrome's policy

*Enforced in:* `internal/certinfo.embeddedSCTs` for the count,
`internal/ctlogs.Parse` and `internal/ctlogs.CheckEmbedded` for the check,
`internal/policy.DescribeTransparency` for what it means,
`internal/policy.JudgeChromeCT` for whether Chrome would accept them, joined
in `internal/scan.checkReceipts`

*Guarded by:* `TestParseSCTListCountsTimestampsAndLogs`,
`TestParseSCTListRefusesMalformedInput`, `FuzzParseSCTList`,
`TestDescribeTransparencySeparatesTheFourSituations`,
`TestLoggedNoteDoesNotClaimTheReceiptsWereVerified`,
`TestBothCountsAreReported`, `TestTransparencyReachesThePage`,
`TestTheCarriedListIsGooglesSigned`, `TestAListGoogleDidNotSignIsRefused`,
`TestALogWhoseIdentifierIsNotItsKeyIsRefused`,
`TestTheReceiptsInARealCertificateVerify`,
`TestReceiptsCheckedAgainstTheWrongIssuerDoNotVerify`,
`TestWithoutTheIssuerNothingIsVerified`,
`TestAReceiptFromALogNotInTheListIsUnknownRatherThanFalse`,
`TestThePrecertificateHasNoReceiptList`,
`TestAHandshakeReceiptSignsTheCertificateItself`,
`TestAMalformedReceiptIsUnreadable`, `TestDifferenceSeesWhatChanged`,
`FuzzReadReceipts`, `TestVerifiedReceiptsNameTheListTheyWereCheckedAgainst`,
`TestAVerifiedReceiptIsAPromiseAndNotAnInclusion`,
`TestUncheckedReceiptsAreSaidNotToBeVerified`,
`TestABadSignatureIsSaidAndNotGraded`,
`TestAReceiptFromAnUnlistedLogIsUnsettledNotFalse`,
`TestAnUnreadableReceiptIsUnsettled`,
`TestTheTransparencyLineSaysHowManySignaturesVerified`,
`TestCoverageSaysVerifiedOnlyWhenEveryReceiptWas`,
`TestTheReceiptsLimitNamesTheListAndWhosePolicy`,
`TestChromesPolicyIsAppliedAsItIsWritten`,
`TestARetiredLogCountsOnlyForWhatItSignedBeforeRetiring`,
`TestNothingToCompareIsNotAVerdict`, `TestTheLineSaysWhetherChromeWouldAccept`,
`TestReceiptsOnlyFromRetiredLogsSayWhy`,
`TestAScanChecksTheReceiptsItCounts`,
`TestAChainWithoutItsIssuerVerifiesNothing`,
`TestNoCertificateMeansNothingChecked`, `TestAHandshakeReceiptIsCheckedToo`,
`TestTheTransparencyJoinChecksTheReceipts`,
`TestAListNamingTooManyLogsIsRefused`, `TestThePoisonExtensionIsRemovedToo`,
`TestAReceiptNamingAnotherHashIsUnsupported`,
`TestCheckExitsOneWhenTheLogsChanged`,
`TestAMoveAmongTheStatesThatCountAsksForNothing`,
`TestAChangeThatCanMoveAVerdictAsksForARefresh`,
`TestOnlyTheStatesThatCountAreQuiet`

### R3d — A limit of this scanner's network is not a fault of the server

*Enforced in:* `internal/safedial.SingleFamilyError`,
`internal/safedial.soleFamily`, `internal/tlsprobe.classifyHandshakeError`

*Guarded by:* `TestASingleFamilyIsNamedAndAMixedOneIsNot`,
`TestTheFamilyWrapperHidesNothing`,
`TestAnUnreachableHostSaysWhichFamilyWasTried`,
`TestAConnectTimeoutSaysPort25MayBeBlocked`,
`TestEveryExchangerTimingOutSaysPort25MayBeBlockedHere`

### R4 — Nothing measured is not the same as passing, or as failing

*Enforced in:* `internal/policy.Ungraded`, `policy.Worst`,
`policy.GradeVersion` (`version.unknown`), `policy.GradeCipher`
(`cipher.unrecognised`), `policy.GradeLeaf` (`cert.key-algorithm-unrecognised`),
`internal/sarif.Write` (a report that graded nothing is not written, since the
tools that read the file close what an empty list leaves out)

*Guarded by:* `TestNothingMeasuredIsUngraded`,
`TestAReportThatGradedNothingHasNoList`,
`TestTheFindingsAreWrittenForWhatWasGraded`,
`TestUnreachableTargetIsUngraded`,
`TestNothingIsLeftOutOfTheCertificateBlockBecauseItIsEmpty`,
`TestEveryDeclarationIsListedWhetherOrNotItWasThere`,
`TestTheContentPolicyAndThePageAreSaidInWords`,
`TestWhatTheSiteDeclaredReachesTheResult`,
`TestWhatTheSiteDeclaresIsDrawnInBothFaces`,
`TestTheProtocolIsAFactAndNotAFinding`,
`TestTheVersionOfHTTPThatCarriedTheResponseIsRecorded`,
`TestTheServiceDoesNotSpeakHTTP2`,
`TestTheMailPathDrawsItsRowsWhateverTheMXSays`,
`TestAChainNothingWasAttemptedAtSaysSo`,
`TestEveryStatedReasonIsTrueOfTheSuite`, `TestAClosedConnectionIsNotARefusal`,
`TestSilenceIsNotARefusal`, `TestOnlyAFatalAlertIsARefusal`,
`TestLegacyNeverTurnsNoVerdictIntoStrong`,
`TestAnExchangerThisClientCouldNotNegotiateWithIsNotGraded`,
`TestExchangersNotContactedAreSaidNotToHaveBeen`,
`TestAnUnmeasuredExchangerIsNotGradedUnderAnEnforcingPolicy`,
`TestARefusedGreetingIsNotMeasured`,
`TestTheMailVerdictMatrix`, `TestTheDNSVerdictMatrix`,
`TestTheHSTSVerdictMatrix`, `TestTheTransportVerdictMatrix`,
`TestAnUnmeasuredTLS13IsNeitherStrongNorWeak`,
`TestAServerAnsweringTLS13InTLS12IsARefusal`,
`TestAHostAcceptingEveryPortIsNotGradedForIt`,
`TestTheWalkIsValidatedOnlyWhereEveryAnswerWas`,
`TestTheResolverIsSaidToHaveValidatedOnlyWhatItValidated`,
`TestOnlyARefusalOrASilenceSaysNothingAnswers`,
`TestAnUnaskedPlaintextAddressIsNotOneWhereNothingAnswered`,
`TestAnUnreadRecordIsNotAnAbsentOne`, `TestAnMTASTSRecordNotReadIsNotAnAbsence`,
`TestTLSReportingIsOnlyTrueWhenTheRecordSaysSo`,
`TestTextRecordsNotReadCarryTheReason`, `TestTextRecordsNotReadAreNotNone`,
`TestARouteNotEstablishedSaysWhyAndTheBoundIsSaid`,
`TestTheRoutesNotAskedAndNotEstablishedAreSaid`,
`TestAQuestionNotAnsweredIsSaidAndIsNotPassing`,
`TestARegistryWithNoServiceIsNotAnUnansweredOne`,
`TestTheLogsColumnClaimsOnlyWhatTheLogsReturned`,
`TestOnlyWhatWasAskedSettlesAPort`, `TestAPortTheScanRanOutOnIsNotSilent`,
`TestAFailedIPv6LookupIsNotAGoneName`,
`TestAZoneRecordNotReadIsNotANameInsideAZone`,
`TestAZoneRecordNotReadIsDrawnAsNotRead`,
`TestOneNetworkIsNotSaidWithAServerUnread`,
`TestAServerThatDidNotAnswerIsNotARefusal`,
`TestAddressesWhoseQuestionWentUnansweredAreCountedApart`,
`TestNoHostAnsweringIsNotACertificateThatNamedNothing`,
`TestOneLookupFailingDoesNotLoseTheOthers`,
`TestASourceThatReadPartSaysWhatItCouldNotRead`,
`TestTheDKIMRowDoesNotCallAnUnreadSelectorEmpty`

### R4a — A verdict's stated reason is true of the thing it grades

*Enforced in:* `internal/policy.cipherRules`; for a verdict withheld where
something was measured, the `Withheld` reason the mail, DNS, TLS and web
results carry, which both faces print in place of "nothing was measured"

*Guarded by:* `FuzzGradeCipher`, `TestEveryStatedReasonIsTrueOfTheSuite`,
`TestForwardSecrecyIsNeverDeniedOfASuiteThatHasIt`,
`TestAWithheldGradeSaysWhyOnBothFaces`,
`TestEveryReasonAMailGradeWasWithheldIsSaid`, `TestTheMailVerdictMatrix`,
`TestTheDNSVerdictMatrix`, `TestSettlingWithdrawsOnlyStrong`,
`TestAnUnfinishedTransportDoesNotEndStrong`,
`TestExchangersThatNeverAnswerDoNotCostTheReport`,
`TestAnUnfollowedRedirectIsNotADestination`,
`TestAZoneRecordNotReadIsNotANameInsideAZone`

### R4b — Trust and expiry are separate questions, asked separately

*Enforced in:* `internal/certinfo.trustedWithinValidity`

*Guarded by:* `TestAnExpiredUntrustedChainIsNotReportedTrusted`,
`TestTrustWithinValidityAsksARealQuestion`

### R5 — One insecure option makes the configuration insecure

*Enforced in:* `internal/policy.Worst`, used by `tlsprobe.summarise` and
`tlsprobe.mergeLegacy`

*Guarded by:* `TestWorstCaseAggregation`,
`TestAServerSpeakingOnlySSL3IsGradedInsecure`,
`TestAnExportSuiteAcceptedIsGraded`, `TestANullSuiteAcceptedIsGraded`,
`TestAFiniteFieldOrAnonymousSuiteAcceptedIsGraded`,
`TestAnUnansweredDHEOrAnonymousHelloIsSaidToBeUnsettled`,
`TestNeitherFamilyIsAskedWhenNothingAnswered`,
`TestALegacyFindingIsCountedOnce`

### R6 — Correct configuration is not penalised

*Enforced in:* `tlsprobe.summarise`, `policy.GradeLeaf`, `certinfo.Analyse`

*Guarded by:* `TestUnsupportedVersionsDoNotContributeFindings`,
`TestSelfSignedDoesNotAlsoReportUntrustedChain`,
`TestPresentIssuerIsNotAnIncompleteChain`,
`TestARefusalIsMeasuredAndCostsNothing`

### R7 — Results do not depend on the platform

*Enforced in:* `internal/certinfo.chainComplete`,
`internal/truststore.defaultStore`, `internal/rootstores.Parse`,
`internal/rootstores.Set.Judge`, `internal/certinfo.judgeStores`,
`internal/policy.StoresLine`, `internal/certinfo.resolveRoots`,
`internal/scan.Scanner.Roots`, `cmd/porchd`, `internal/truststore`,
`internal/webprobe.Prober.Roots`, `internal/webscan.Scanner.Roots`,
`internal/policy.TrustStoreUnreadable`, `internal/dnsclient`
(`resolver_unix.go`, `resolver_windows.go`, `Client.ask`),
`.github/workflows/ci.yml`

*Guarded by:* `TestMissingIssuerIsAnIncompleteChain`,
`TestPresentIssuerIsNotAnIncompleteChain`,
`TestARootThatDoesNotMatchItsFingerprintIsRefused`,
`TestAnUnknownStoreOrStatusIsRefused`, `TestEachStoreAnswersForItself`,
`TestTheDistrustDateIsTheLastDayTrusted`,
`TestTheCarriedStoresTrustARealChain`,
`TestTheSummaryIgnoresWhenAFileWasFetched`,
`TestChromeAnchorsAreReadWithTheirConstraints`,
`TestACertificateNotMatchingItsListedFingerprintIsRefused`,
`TestCheckExitsOneWhenAStoreChanged`, `TestTheStoresLineGroupsByWhatEachSaid`,
`TestAllStoresTrustingIsOneSentence`,
`TestAStoreThatRefusesIsSaidBesideTheVerdict`,
`TestAConditionalStoreIsUnsettled`, `TestADistrustDateThatAppliesIsSaid`,
`TestStoresNotUsedAreUnsettledWithTheReason`,
`TestTheTrustStoreLimitSaysWhatTheOtherStoresAre`,
`TestThePageReadsTheStoresLineTheAPISends`, `TestTheReportPrintsTheStoresLine`,
`TestAnalyseNamesWhatEachStoreMakesOfTheChain`,
`TestAFileNamingTooManyRootsIsRefused`,
`TestAnExpiredChainIsJudgedWithinItsValidity`, `TestTheSummaryNamesTheStore`,
`TestTheBestPathToARootDecides`, `TestBuildCarriesWhatEachStoreTrustsForTLS`,
`TestAnUnparseableRootMatchingItsFingerprintIsLeftOut`,
`TestTheRootsPassedInAreTheOnesThatDecide`,
`TestANilPoolBecomesTheSystemPoolRatherThanThePlatformVerifier`,
`TestEachPlatformResolvesToAPoolThatIsOnlyAPool`, `TestTheCarriedPoolIsACopy`,
`TestTheClientResolvesItsStoreAndKeepsNothingOpen`,
`TestTheServiceTakesItsStoreFromTheResolver`, `TestAPoolPassedInIsNotReplaced`,
`TestAnUnreadableStoreIsNotReportedAsAnUntrustedServer`,
`TestTheTestRootIsTheStoreAnalyseUses`,
`TestTheScannersTrustStoreIsWhatJudgesTheChain`,
`TestAnEmptyTrustStoreStopsTheServiceStarting`,
`TestADeadResolverIsFollowedByTheNextOne`,
`TestTheResolverThatAnsweredIsAskedFirstNextTime`,
`TestEveryResolverFailingKeepsTheFirstReason`, `TestAnEmptyResolverSetSaysSo`,
`TestAConfiguredResolverIsTheOnlyOneAsked`, `TestEveryNameserverIsRead`,
`TestAnUnusableNameserverIsSkipped`, `TestTheNameserverListIsBounded`,
`TestAFileWithNoNameserverIsNoResolver`, `TestAMissingResolvConfIsNoResolver`,
`TestANameserverListIsSplitHoweverItWasWritten`,
`TestARegistryStringIsDecoded`, `TestTheMachineReportsUsableResolvers`,
`TestTheResolverListDropsWhatCannotBeAsked`, `TestTheResolverListIsBounded`,
`TestTheResolverFlagReachesTheScanner`,
`TestNoResolverFlagLeavesTheMachinesOwnConfiguration`,
`TestTheResolverFlagReachesEveryLookup`, `TestEveryInstallationHasAResolver`,
`TestAResolverThatIsNotAnAddressAndPortIsRefused`,
`TestAServiceResolverReachesTheMailCheck`, `TestEveryReleasedPlatformIsVetted`,
`TestAnUnreadableStoreResolvesToAnEmptyPoolRatherThanNil`,
`TestTheRootsPassedInAreWhatVerifiesAWebChain`,
`TestAStoreWithoutTheAuthorityRefusesTheChain`,
`TestAnUnreadableStoreIsCarriedIntoTheReport`,
`TestAReadableStoreIsNotReportedAsUnreadable`,
`TestTheClientCarriesNoWeakeningTLSSetting`,
`TestTheScannersTrustStoreDecidesTheHandshake`,
`TestAProberWithItsOwnTrustStoreKeepsIt`,
`TestAnUnreadableStoreIsSaidInWordsRatherThanAsAnUnreachableSite`,
`TestAReadableStoreAddsNoNote`, `TestOneSentenceSaysTheStoreCouldNotBeRead`,
`TestTheConstructorGivesEveryCheckTheSameTrustStore`,
`TestReplacingTheWebScannerCannotDropTheTrustStore`

### R8 — Rules that change on a schedule are written as schedules

*Enforced in:* `internal/policy.MaxValidityDays`

*Guarded by:* `TestMaxValidityDaysFollowsTheSchedule`,
`TestValidityIsJudgedAtIssuance`

### R11 — A measurement that stopped early is not a measurement

*Enforced in:* `internal/tlsprobe.enumerateCiphers`,
`internal/tlsprobe.isNoSharedSuite`, `internal/tlsprobe.summarise`,
`internal/scan.settle`, `internal/policy.principalUnread`

*Guarded by:* `TestATruncatedSuiteListIsNotReportedAsComplete`,
`TestAnUnfinishedListCannotProduceStrong`,
`TestOnlyARefusalFinishesAnEnumeration`,
`TestAnUnfinishedTransportDoesNotEndStrong`,
`TestAnUnfinishedTransportKeepsWhatItFound`, `TestSettlingWithdrawsOnlyStrong`,
`TestUnreadPrincipalRecordsAreNotStrong`, `TestReadRecordsStillGradeAsTheyDid`

### R12 — A failure to measure is never drawn as a measurement

*Enforced in:* `internal/tlsprobe.VersionResult.Refused`,
`internal/tlsprobe.classifyHandshakeError`,
`internal/tlsprobe.suiteCoverageApplies`, `internal/web/assets/app.js`
(`outcomeCell`, `ciphers`, `transparencyText`), `cmd/porch-scan.printVersions`,
`cmd/porch-scan.printCiphers`

*Guarded by:* `TestOnlyAServerRefusalIsCalledOne`,
`TestARefusedVersionIsTheWordAlone`, `TestATruncatedListSaysSoWhereItIsShown`,
`TestAVersionThatCouldNotBeMeasuredIsNotCalledRefused`,
`TestATruncatedCipherListIsMarkedOnTheTable`,
`TestUnreadableTimestampsDoNotBecomeAMeasurement`,
`TestTheLimitsOfThisClientAreStatedWhenNothingWasAccepted`,
`TestTheClassesTheScriptAddsAreStyled`, `TestClientRefusalIsNotServerRefusal`,
`TestAVersionThatCouldNotBeMeasuredIsNotDrawnAsRefused`,
`TestASerialTooSmallToBeRandom`, `TestThePostQuantumQuestionHasThreeAnswers`,
`TestTheMailPostQuantumLineCountsWhatWasMeasured`,
`TestTheOverviewSaysPostQuantumOnlyWhereMeasured`,
`TestAPostQuantumAnswerThatMovedIsCompared`

### R13 — An exit status is a verdict, and `ungraded` is not zero

*Enforced in:* `cmd/porch-scan.exitCode`

*Guarded by:* `TestUngradedIsNotAPass`,
`TestAnUngradedTargetIsNotHiddenByAGoodOne`,
`TestSeverityOutranksAnAbsentResult`

### R14a — A chain is graded, not only checked for trust

*Enforced in:* `internal/policy/chain.go`, `internal/certinfo.worstAcross`,
`internal/certinfo.issuerConstraints`

*Guarded by:* `TestMain`, `TestASoundIssuerRaisesNothing`,
`TestWhatAnIssuerIsGradedOn`, `TestBothGradersFireOnTheSameCryptography`,
`TestAnIssuerIsNotGradedOnWhatItIsNot`, `TestAWeakIssuerReachesTheVerdict`,
`TestARootIsNotGradedAndTheReportSaysWhy`,
`TestAnIssuerSubjectCannotRewriteTheReport`,
`TestTheVerdictIsTheWorstAcrossTheChain`,
`TestAFindingAboutAnIssuerReachesTheFindings`,
`TestASoundLeafTakesItsIssuersVerdict`, `TestTheTestRootIsTheStoreAnalyseUses`,
`TestAConstrainedIssuerIsDescribed`, `TestAnUnconstrainedIssuerSaysNothing`,
`TestARootsConstraintsAreNotReported`, `TestAConstraintCannotRewriteTheReport`

### R14 — A chain reachable at any version is a chain reachable

*Enforced in:* `internal/tlsprobe.differingChains`, `internal/scan.Scan`,
`internal/scan.Result.Findings`, `internal/scan.Result.Notes`

*Guarded by:* `TestAChainServedOnlyToOldClientsIsSeen`,
`TestTheSameLeafOverAnotherPathIsAnotherChain`,
`TestAChainDigestCoversEveryCertificateInOrder`,
`TestTheSameWholeChainEverywhereIsNoAlternate`,
`TestAChainDigestKnowsWhereEachCertificateEnds`,
`TestNoApplicationProtocolIsReported`,
`TestOneCertificateForEveryVersionProducesNoAlternate`,
`TestAWeakCertificateBehindAnOldVersionIsGraded`

### R15 — A rule that cannot fire is named, not counted

*Enforced in:* `internal/tlsprobe.probedVersions`,
`internal/tlsprobe.candidateSuites`, `internal/rawhello.SSL3`,
`internal/rawhello.Export`, `internal/rawhello.Null`, the list in
`internal/tlsprobe/reachable_test.go`

*Guarded by:* `TestEveryGradingRuleIsReachableOrNamed`,
`TestEveryUnreachableRuleIsInTheKnownGaps`

### R16 — One result, two renderers, one set of facts

Every page that draws a report draws it in one frame (`reportFrame` in
`internal/web/assets/app.js`): the console, the demonstration, a check's own
page and History, through the same builders, and the names inventory in the
same cover (`namesFrame`). The demonstration's front page draws a short view
over that report, taken from it once it is drawn (`porchDraw`) and never from
the answer a second time. The builders draw evidence; the frame draws the
verdict and the one list of rules found broken, so neither is drawn twice.
What a check measured is said on both faces in the same words: a line the
server composes (the zone's timers, its keys and digests, a chain
certificate) is composed once in `internal/policy` and printed by both, and
the limits every run of a check shares are named at its card's foot, beside
the method, while a limit of this host stays in the report. A line that
counts (the files asked for, the ports asked on) carries what it counted,
item by item, folded under it on the page, printed open on paper, and
grouped by what came back in the terminal; a silent port is "no answer from
here", never closed.
Each check is a card whose head, held in view while the card is read, has
the check's verdict stamped beside its name, above the evidence; a check with
no verdict is marked in a dashed stamp that no verdict is drawn in.
Every labelled value on a card is drawn one way, its name in a band down the
left and the value beside it, and the band is one width in every card.
A finding says where it was seen in the same words on both faces: the rows
its rule names in `internal/policy`, which the page links to and the terminal
prints.

*Enforced in:* `cmd/porch-scan.printReport`, `cmd/porch-scan.printCertificate`,
`cmd/porch-scan.printFindings`, `internal/policy.Finding.SeenIn`,
`internal/scan.Result.Notes`, `internal/policy.LeaksChecked`,
`internal/policy.ExposureChecked`, `internal/web/assets/app.js` (`reportFrame`,
`reportShow`, `namesFrame`, `checkedList`)

*Guarded by:* `TestEachCheckHasARowAndAStateOfItsOwn`,
`TestAnUnchosenCheckKeepsARowItCannotOpen`, `TestAVerdictIsStampedAtTheHeadOfItsCard`,
`TestAnAbsentVerdictIsNeverDrawnAsOne`, `TestAReportOnPaperIsTheReport`,
`TestAHeldHeadFloatsClearOfTheWindow`, `TestAListOfNamesIsSetOneMarkEach`,
`TestALoggedCertificateIsSetFromItsEntry`, `TestTheNamesAreDrawnInTheFrame`,
`TestTheWindowIsDrawnFromTheReport`,
`TestBothFacesOfTheReportShowTheSameFacts`,
`TestAReportSaysWhatWasMeasured`, `TestWhatWasMeasuredIsOnBothFaces`,
`TestAMaxAgeReadsInItsOwnUnit`, `TestTheZonesOwnSettingsAreSaidInALineEach`,
`TestTheChainIsSaidOneCertificateALine`,
`TestWhatALineCountedIsOnBothFaces`,
`TestEveryItemAskedIsNamedWithWhatCameBack`,
`TestTheLeaksRowListsEveryPathAsked`, `TestAPathWithNoAnswerIsNamed`,
`TestThePageReadsTheLegacyFieldsTheAPISends`,
`TestSSL3IsAVersionRowInTheSameWords`,
`TestTheHandWrittenHellosArePrintedWithWhatTheyFound`,
`TestSSL3HasOneRowAndItNamesTheSuite`,
`TestTheLegacySectionMatchesTheTerminal`,
`TestNothingIsPrintedForAQuestionNotAsked`,
`TestThePageReadsTheExchangerFieldsTheAPISends`,
`TestEachExchangerIsARowInThePagesWords`,
`TestExchangersNotContactedAreARowSayingWhy`,
`TestThePostQuantumBandSaysTheServersSentences`,
`TestThePageReadsThePostQuantumFieldsTheAPISends`,
`TestTheTerminalSaysWhereAFindingWasSeen`,
`TestEveryRowAFindingNamesIsOneItsCheckDraws`,
`TestEveryLabelledValueIsDrawnInOneBand`

### R17 — A finding claims what was measured, not what it implies

*Enforced in:* the rationale of `cert.roca` in `internal/policy/cert.go`

*Guarded by:* `TestTheFingerprintReachesTheReport`

### R19 — A report says how much of the picture it reached, and never more than once

*Enforced in:* `internal/policy/coverage.go`, `internal/scan.coverageFacts`,
`internal/web/assets/app.js`, `internal/web/assets/style.css`

*Guarded by:* `TestCoverageNamesNothingItDidNotReach`,
`TestCoverageIsEmptyWhenNothingWasReached`,
`TestEachClauseWaitsForWhatItDescribes`, `TestCoverageIsOneSentence`,
`TestCoverageClaimsOnlyTheSuitesThisClientOffers`,
`TestTheCoverageLineSaysWhatWasReached`,
`TestAScanThatReachedNothingClaimsNoCoverage`,
`TestAWeakOrInsecureVerdictSaysWhatItMeans`,
`TestBothFacesSayWhatAVerdictMeansInTheSameWords`,
`TestTheVerdictIsGivenBeforeItIsExplained`,
`TestTheVerdictRowIsSeparateFromWhatIsWrittenUnderIt`

### R18 — A note carries the kind of claim it makes

*Enforced in:* `internal/policy/note.go`, `internal/policy/standing.go`;
`noteSections` in `cmd/porch-scan`; `NOTE_SECTIONS` in
`internal/web/assets/app.js`; `assets/method.html`

*Guarded by:* `TestEveryNoteInAReportCarriesAKind`,
`TestBothFacesNameTheSameNoteSections`,
`TestEveryMeasuredNoteStartsFoldedAndSaysWhatItHolds`,
`TestTheStandingLimitsAreNamedAndLinked`,
`TestTheReportPointsAtTheLimitsItDoesNotPrint`

### R9a — A CAA value is an authority and its parameters, not one string

*Enforced in:* `internal/policy.readable`, applied by
`internal/policy.describeAuthorities`; `internal/policy.bindings` for the
RFC 8657 account and method limits

*Guarded by:* `TestCAAParametersAreNotMistakenForAuthorities`,
`TestAuthoritiesWithoutParametersAreUnchanged`,
`TestAnAuthorityIsBoundOnlyIfEveryPropertyBindsIt`

### R10 — A report cannot act on the display that shows it

*Enforced in:* `internal/certinfo.sanitise`, applied by `trimmer.text`;
`internal/certinfo.mixedScriptNote`, `internal/certinfo.confusableScripts`;
`internal/certinfo.distinguishedName`, `internal/ctsearch.clean`,
`internal/display.Mark`, `internal/dmarcreports`, `internal/securitytxt`,
`internal/markup`, `internal/spf`, `internal/dkim`,
`internal/webprobe.recorded`, `internal/dnsscan`, `internal/announce`

*Guarded by:* `TestAMonitorsAnswerCannotActOnTheDisplay`,
`TestOnlyANameShapedTokenIsKept`, `TestAGreetingIsReadForTheListAndNothingElse`,
`TestNothingCanActOnTheDisplay`, `TestAContactCannotActOnTheDisplay`,
`TestAReportAddressCannotActOnTheDisplay`,
`TestAHostAPageNamesCannotActOnTheDisplay`, `TestARecordCannotActOnTheDisplay`,
`TestControlCharactersInCertificateFieldsAreNeutralised`,
`TestC1ControlsAreNeutralisedToo`, `TestTrimmingCutsOnARuneBoundary`,
`TestNothingCanRewriteHowTheReportReads`, `TestANameInTwoAlphabetsIsSaid`,
`TestALookalikeNameIsNotRewritten`,
`TestAnOrdinaryNameRendersExactlyAsItDidBefore`,
`TestAParsedOrdinaryNameRendersExactlyAsItDidBefore`,
`TestAnExtendedValidationNameIsReadable`,
`TestAnExtendedValidationSubjectReachesTheReport`,
`TestAValueThatLooksLikeTheGrammarIsEscaped`,
`TestWhatAServerSentCannotActOnADisplay`, `TestATextRecordCannotActOnADisplay`,
`FuzzReadPage`, `TestAPolicyInThePageIsNotSerialised`, `FuzzScriptPolicyLine`,
`FuzzParsePolicy`, `FuzzParseSecurityTxt`, `FuzzSPFWalk`, `FuzzDKIMRecord`,
`FuzzReportDestinations`

### R20 — A value does not repeat the heading it is printed under

*Enforced in:* `internal/policy.DescribeCipher`

*Guarded by:* `TestACipherDescriptionDoesNotRepeatItsProtocolVersion`,
`TestEveryTLS13SuiteReportsTheSameKeyExchange`

### R21 — Where no document sets a threshold, the measurement is reported and not graded

*Enforced in:* `internal/policy/web.go`, `internal/policy/cookies.go`,
`internal/policy/headers.go`, `internal/tlsprobe.Fallback` (whether a
downgraded hello carrying `TLS_FALLBACK_SCSV` is refused: described, never
graded, because what a downgrade costs is the grade of the version it lands on),
`internal/policy/software.go` (the software a server names and whether with a
version: reported, never graded, and the version itself never kept)

*Guarded by:* `TestSixMonthsIsTheFloor` (a threshold a document does set is
graded, at that document's number),
`TestSoftwareNamedIsReportedAndNeverGraded`,
`TestWhatEachGreetingNamedIsOneRowAndOneSentence`,
`TestTheNameIsKeptAndTheVersionIsNot`,
`TestANameServersAnswerKeepsTheNameAndNotTheVersion`,
`TestTheGreetingNamesTheServerAndIsNotKept`,
`TestTheSoftwareNamedIsKeptWithoutItsVersion`,
`TestWhatAGreetingNamedReachesTheReport`,
`TestTheSoftwareTheResponseNamedReachesTheRow`,
`TestWhatAGreetingNamedIsARow`,
`TestTheFallbackSignalIsReadInAllThreeWays`,
`TestTheFallbackIsNotAskedOfASingleVersion`,
`TestAnExchangerCertificateThatFailsIsDescribedAndNotGraded`,
`TestIncludeSubDomainsIsDescribedAndNotGraded`,
`TestATemporaryRedirectIsDescribedNotGraded`,
`TestAPermanentRedirectIsNotCalledTemporary`,
`TestNothingOnPortEightyIsObservedRatherThanGraded`,
`TestEveryWebFindingIsUsableOnItsOwn`, `TestAdviceIsReportedAndNotGraded`,
`TestACookieABrowserWillNotStoreIsGraded`,
`TestACorrectlySetCookieIsNotGraded`,
`TestACookieSetOverPlaintextIsNotChargedForMissingSecure`,
`TestNoCookiesProducesNothing`, `TestOneFaultAcrossManyCookiesIsOneFinding`,
`TestEveryCookieFindingCitesSomethingAndNamesItsRuleSet`,
`TestACookieNameIsCarriedThroughAsText`,
`TestTheCookieRulesReachAGradedReport`,
`TestACookieIsNotReadFromAHopThatFailed`,
`TestACookieCarriesTheTransportItWasSetOn`,
`TestCorsHeadersThatContradictEachOtherAreGraded`,
`TestEitherHalfOfTheCorsPairAloneIsNotGraded`,
`TestAPageThatTrustsAnyOriginWithCredentialsIsInsecure`,
`TestOnlyBothHalvesOfTheReflectionAreGraded`,
`TestThePageIsReadAsABrowserReadsIt`,
`TestTheRowSaysWhetherAnotherSiteWasNamedBack`,
`TestHowThePageAnsweredAnotherSiteReachesTheReport`,
`TestTheOriginInTheSentenceIsTheOneThisProgramSends`,
`TestTheRecommendedHeadersAreReportedAndNotGraded`,
`TestNosniffIsReportedAndNotGraded`,
`TestAContentSecurityPolicySupersedesTheOlderFramingHeader`,
`TestAPolicyWithoutFrameAncestorsDoesNotHideMissingFramingProtection`,
`TestOnlyFrameAncestorsInAHeaderSupersedesXFrameOptions`,
`TestARepeatedDirectiveMakesTheHeaderNothing`,
`TestAPolicyFromAnotherHostIsNotThisHostsPolicy`,
`TestAnUnfollowedRedirectIsNotADestination`,
`TestAnUnfollowedChainIsNeitherGradedNorSound`,
`TestEmptyDirectivesAreNotRepeats`,
`TestAReportOnlyFrameAncestorsIsNotFramingProtection`,
`TestALocationTooLongToFollowIsUnfollowed`,
`TestAReportOnlyPolicyIsDescribedAsNotYetEnforcing`,
`TestAHostThatAnsweredNothingIsNotDescribedAsSendingNoHeaders`,
`TestASiteThatSendsEverythingIsToldNothing`, `TestTheReportedListIsStable`,
`TestTheHeaderRulesReachAGradedReport`,
`TestTheHeadersReadAreTheOnesOnTheResponseAVisitorLandsOn`,
`TestTheIPv6LineSaysWhatWasRead`,
`TestTheExchangersIPv6LineCountsWhatWasRead`,
`TestWhetherTheExchangersHaveIPv6IsReadAndSaid`,
`TestTheIPv6LineReachesBothFaces`

### R22 — One rule set grades one check, and every verdict names its own

*Enforced in:* `internal/policy` (`TLSVersion`, `WebVersion`,
`WebStandingLimits`); `internal/httpapi` (`checkNames`, `CheckCounts`,
`Snapshot.Checks`)

*Guarded by:* `TestEveryRuleSetNamesTheToolAndTheCheck`,
`TestTheWebLimitsAreItsOwn`, `TestEveryWebFindingIsUsableOnItsOwn`,
`TestTheChangeLogCoversTheCurrentPolicy`,
`TestThePublishedFieldsKeepTheirNamesAndTheirMeaning`,
`TestTheTopLevelFiguresAreTheTLSCheck`,
`TestEveryCheckBlockNamesItsOwnRuleSet`,
`TestAWebScanDoesNotMoveTheTLSFigures`, `TestACheckWithNoScansHasNoBlock`,
`TestOnlyKnownChecksAreCounted`, `TestEveryCountedCheckCanOccur`,
`TestAMailScanIsCountedAsOne`,
`TestAFileWithoutCheckBlocksRestoresIntoTheTLSBlock`,
`TestARollbackReadsTheTLSFiguresAndIgnoresTheRest`,
`TestRestoreFiltersUnknownChecks`,
`TestARestoredBlockDoesNotCarryTheOldRuleSetName`,
`TestSnapshotEqualityCoversTheCheckBlocks`,
`TestTheDailyFigureResetsForEveryCheck`,
`TestThePublishedCheckFiguresStandStillToo`,
`TestAWebScanIsCountedAgainstItsOwnCheck`, `TestTheWebEndpointAnswersAReport`

### R24 — The DNS check grades what breaks resolution, and reports the zone's own choices

*Enforced in:* `internal/policy.GradeDNS`, `internal/dnsscan`,
`internal/dnsclient.Client.AskServer`, `internal/httpapi.Server.dnsCheck`,
`cmd/porch-scan.runDNS`, `internal/web.consoleChecks`

*Guarded by:* `TestAZoneThatIsServedAndSignedReadsStrong`,
`TestTheDelegationIsGradedAgainstWhatIsRequired`,
`TestABrokenChainIsTheFindingThisExistsFor`,
`TestASHA1DigestIsSaidWhereTheChainWorks`,
`TestANameInsideAZoneIsNotGradedAsOne`,
`TestANameInsideAZoneSaysTheChainWasNotRead`,
`TestTheBoundariesAreAskedBeforeAnythingIsLookedUp`,
`TestTheSigningAlgorithmsAreGradedAsRFC8624SortsThem`,
`TestHowAbsentNamesAreProvedIsReadAndOnlyIterationsAreGraded`,
`TestANameServerThatIsAnAliasIsGraded`,
`TestAServerThatDoesNotAnswerForTheZoneIsFoundByAskingIt`,
`TestOnlyTheDomainsOwnServersAreAskedAboutOtherDomains`,
`TestWhatLooksLikeAnAnswerFromAServerAndIsNot`,
`TestWhatAskingAServerFoundIsDrawnInBothFaces`,
`TestTheDelegationIsAskedOnlyWhereProofWasRequired`,
`TestTheCommandLineAsksTheZonesOwnServers`,
`TestTheZoneAboveIsAskedWhichServersItHandsOut`,
`TestAParentThatWasNotAskedIsNotAgreement`,
`TestADelegationIsReadFromTheAuthoritySection`,
`TestOnlyAQuestionAboutServersReadsTheDelegation`,
`TestWhatTheZoneAboveHandsOutIsDrawnInBothFaces`,
`TestWhetherTheServersHoldTheSameCopyIsReadAndNotGraded`,
`TestWhetherTheZoneCanBeReadWholeIsAskedAndReported`,
`TestOnlyTheDomainsOwnServersAreAskedWhichSoftwareTheyRun`,
`TestAServerIsAskedWhichSoftwareItRuns`,
`TestTheQuestionAboutSoftwareGoesThroughTheGuard`,
`TestWhatAServerSaysItRunsIsDrawnInBothFaces`,
`TestWhenTheSignaturesRunOutIsReadAndOnlyExpiryIsGraded`,
`TestWhenASignatureRunsOutIsReadFromTheAnswer`,
`TestASignatureIsReadOnlyWhereTheRecordsAre`,
`TestAShortSignatureIsRefusedRatherThanReadPastItself`,
`TestWhenTheSignatureRunsOutIsDrawnInBothFaces`,
`TestTheAddressTheZoneAboveHandsOutIsReadAndCompared`,
`TestTheAddressesInAReferralAreReadForTheNamesItDelegatedTo`,
`TestTheGlueTheZoneAboveHandsOutIsDrawnInBothFaces`,
`TestEveryLineSaysWhichRecordItCameFrom`, `TestATransferIsAskedForAndNotTaken`,
`TestATransferIsAskedThroughTheGuard`,
`TestATransferReplyMustAnswerTheQuestionAsked`,
`TestAServerThatHandsOutTheZoneIsDrawnInBothFaces`,
`TestASignedZoneSaysItsAlgorithmAndHowItProvesAbsence`,
`TestAnAliasIsReadAndItsTargetIsAskedAbout`,
`TestAnAliasAtTheTopOfAZoneIsGraded`, `TestTheAliasAtANameIsRead`,
`TestTheDigestAndTheTagBothHaveToAgree`, `TestTheDNSEndpointTakesADomain`,
`TestEveryCheckOfferedCanBeRunAndIsExplained`,
`TestEveryCheckNamedCanBeRunAndReachesItsOwnCode`,
`TestTheDNSReportSaysWhatWasReadAndWhatItMeans`,
`TestEveryCheckPointsAtItsOwnPage`,
`TestTheDNSReportSeparatesWhatWasReadFromWhatWasWritten`,
`TestThePublishedRecordsAreBounded`, `TestNoStringLiteralInAScriptIsLeftOpen`,
`TestEveryRuleSetNamesTheToolAndTheCheck`

### R24a — A DNSSEC signature is checked with the zone's own keys, and a limit of the check is not a fault of the zone

The digest at the parent matching a key is half of the link. The key it names
has to sign the zone's key set, and a key in that set has to sign the record
at the top of the zone; both are checked here, by RFC 4034 §3.1.8.1 and RFC
4035 §5.3, with nothing asked that was not asked already. Where the resolver
hands either over without a signature, one of the zone's own servers that
answered for the zone is asked for both, where its servers may be asked at
all; the digest that decides which key counts is still the parent's, read
through the resolver, and the report names the server. A signature is found
wanting only where its key was read, its algorithm is one this verifies, and
the arithmetic says no. An algorithm not implemented here, a key that cannot
be read, an RSA key outside 1024 to 4096 bits, a signer's name compressed
against RFC 4034 §3.1.7, more than eight checks for one record set (KeyTrap,
CVE-2023-50387): each is said as a check not made (R4), never graded.
A resolver that set the AD bit on an answer this check finds wanting is said
as a disagreement, not graded over.

Where the resolver fails the top of the zone, its digest or its keys, those
three are asked once more of the same resolver with the CD bit (RFC 4035
§3.2.2), because a validating resolver answers a zone whose signatures fail
with SERVFAIL and nothing else. What comes back is marked, never believed for
being there, and graded only by what verifying it finds. The end of the top's
signature's validity is dns.signature-expired's and is not counted twice.

*Enforced in:* `internal/dnsscan.readSignatures`,
`internal/dnsscan.checkSignatures`, `internal/dnsscan.checkSet`,
`internal/dnsscan.verifySignature`, `internal/dnsscan.unlessRejected`,
`internal/dnsclient.parseRRSIG`, `internal/dnsclient.Client.LookupUnchecked`,
`internal/policy.GradeDNS`

*Guarded by:* `TestTheRFCExamplesVerify`, `TestAnRSASignatureVerifies`,
`TestWhatThisCannotCheckIsNotAFailure`,
`TestTheSignaturesAreCheckedWithTheZonesOwnKeys`,
`TestSignaturesNotCheckedAreNotGraded`,
`TestSignaturesTheResolverDropsAreReadFromTheZone`,
`TestWhatTheZonesServerSaysIsCheckedToo`,
`TestTheZonesServersAreAskedForSignaturesOnlyWhereTheyMayBe`,
`TestAServerAskedForKeysHandsOverTheirSignatures`,
`TestAZoneTheResolverRejectsIsReadUnchecked`,
`TestASignatureKeepsWhatCheckingItNeeds`,
`TestACompressedSignerGivesTheDateAndNoSignature`,
`TestALiteralNameStaysInsideItsRecord`,
`TestTheTopOfTheZoneIsKeptAsItWasSigned`,
`TestAnUncheckedQuestionSetsCDAndBelievesNoAD`,
`TestTheSignatureCheckReachesBothFaces`, `FuzzParseRRSIG`,
`FuzzVerifySignature`

### R23 — The policy read is the one a browser would hold

*Enforced in:* `internal/webscan` (`securePolicy`, `plaintextPolicy`, `hops`,
`answered`, `Grade`); `internal/policy/web.go` (`GradeReach`, `GradeHSTS`)

*Guarded by:* `TestThePolicyReadIsTheOneABrowserWouldHold`,
`TestAPolicySentOverPlaintextIsFoundSoItCanBeReported`,
`TestAFailedHopIsNotAResponseWithNoHeaders`,
`TestAWholeScanIsGradedAndCarriesItsEvidence`,
`TestACorrectlyReachedSiteIsStrongAndNotSilent`,
`TestAHostThatAnsweredNothingIsNotGradedForItsPolicy`,
`TestAChainEndingOnPlaintextIsNeverSound`,
`TestEveryReportCarriesTheLimitsOfTheMethod`,
`TestNoTLSLimitIsCarriedByAWebReport`,
`TestTheReportSerialisesWithoutItsSecrets`, `TestScanAndGradeAgreeOnTheHost`,
`TestATargetThatIsNotAHostnameIsRefusedBeforeAnythingIsAttempted`

### R25 — A report answers five questions first, and every finding says how to fix it

Every rule names which of five questions it answers and how to put it right,
in one table in `internal/policy/advice.go`: whether someone can send mail as
the domain, whether someone can pass for it, whether anything is broken or
about to break, whether what travels to and from it is protected, and whether
strangers can reach what they should not. Both travel in each finding's JSON,
so the pages, a saved report and the command line say the same. A report of
more than one check opens with the five answers. A question no chosen check
reads says "Not checked", and one its checks could not grade "Not
established", never "No" (R4). A check that measured part of what it reads
says which questions it left unanswered, from the rules that fell silent, and
the others are answered from what it measured: a mail check that cannot
reach port 25 where it ran still answers whether someone can send mail as the
domain, which the records settle. Each finding carries its fix, with the domain
filled into its examples, printed open on paper and printed in the terminal
(R16). None of it is written to the clipboard: with the domain in it, an
example says which host was asked about.

*Enforced in:* `internal/policy/advice.go` (`advised`, `Finding.MarshalJSON`,
`Finding.Advice`), `cmd/porch-scan.printFix`, `internal/web/assets/app.js`
(`QUESTIONS`, `questionsSay`, `reportFix`)

*Guarded by:* `TestEveryRuleSaysWhatItAnswersAndHowToFixIt`,
`TestEveryFixIsAStepAndEveryExampleIsCopyable`,
`TestAFindingCarriesItsQuestionAndFix`,
`TestAMailCheckSaysWhichQuestionsItCouldNotAnswer`,
`TestThePageAsksTheQuestionsTheRulesAnswer`,
`TestAFindingIsPrintedWithItsFix`, `TestTheReportIsOfferedInOneFormatOnly`

### R26 — The Overview answers as a report answers, from what is kept, and says when it was kept

Behind the password, Overview puts every proven domain against the five
questions, answered from the newest report each check kept for it, with a row
of its own beneath it for every name under it that something is kept about. A report's cards and the table answer with one
function, so the two cannot say different things of the same reports (R16,
R25): a question no kept report reads says "Not checked", one that nothing
kept could measure "Not established", and a newest report that did not open
answers nothing and says so (R4). A cell is its answer: a dot where what reads
the question measured it in full, a ring where a good answer rests on part
of it, and a dashed ring where nothing is established, with a key under the
table, so a partial answer is never drawn as a whole one; why is said on
hover, to a screen reader and in the reports a row's name opens. Every row says when
its reports were kept, and the page the first and last of those dates, and
says when some are more than a month old, so an old answer is not read as
today's.
Under the table is what changed between each check's newest report and the
one kept before it, in History's words; a pair in which either measured
nothing is not compared, and the page says so. A domain added and not proven
is not shown, and the page says how many there are. A name under a domain
hangs from it, and a name Watch checks every day says so, only while Watch
is on. Every answer sits on
its name's line, in five columns of one width, so that no answer reads as
belonging to the row above or below it.

The page asks the installation for nothing new: the domain list, History,
one report at a time, and what Watch checks, through the gate. It runs no check, writes nothing to
the browser's stores or the clipboard, and keeps nothing.

*Enforced in:* `internal/web/assets/app.js` (`questionAnswer`,
`overviewAnswers`, `overviewLoad`, `overviewChanges`),
`internal/web/assets/overview.html`, `internal/web/web.go`
(`renderWorkspace`)

*Guarded by:* `TestTheOverviewIsAPartOfTheWorkspace`,
`TestTheOverviewAnswersAsAReportAnswers`, `TestTheOverviewAsksNothingNew`,
`TestThePageAsksTheQuestionsTheRulesAnswer`,
`TestAnInstallationIsAWorkspaceOfFiveParts`,
`TestEveryLabelIsOnTheLineOfWhatItLabels`

## The page

### W1 — Nothing from a report reaches a markup parser

*Enforced in:* `internal/web/assets/app.js`,
`internal/web.contentSecurityPolicy`

*Guarded by:* `TestScriptCannotInjectMarkup`,
`TestPolicyForbidsScriptReachingAMarkupParser`,
`TestScriptBuildsClassNamesFromOneList`

### W2 — The page loads nothing from anyone else

*Enforced in:* `internal/web.setHeaders`

*Guarded by:* `TestNothingFromAnyoneElseIsEnforcedByAHeader`,
`TestContentSecurityPolicyAllowsOnlySelf`

### W2a — Only the demonstration says where it is, and it says what it is

What it says to a search engine, a link preview or an assistant is what its
pages say to a person: the llms.txt, the card a preview shows and the
schema.org microdata on Porch's page repeat the pages' own words, claim
nothing nobody gave (no rating, no review), and run nothing (microdata rather
than a script block). An installation somebody runs says none of it.

*Enforced in:* `internal/web.render`, `internal/web.buildPlain`,
`internal/web.buildLLMs`, `internal/web.socialCards`,
`internal/web/assets/layout.html`, `internal/web/assets/porch.html`

*Guarded by:* `TestACrawlerIsToldWhatThisDeploymentIs`,
`TestEveryPageSaysWhichAddressItIs`,
`TestTheDemonstrationTitlesNameTheToolAndTheMaker`,
`TestPrivacyPageAnswersEveryUrgentQuestion`,
`TestASelfHostedCopySaysWhatItDoes`,
`TestTheDemonstrationTellsAnAssistantWhatItIs`,
`TestPorchsLLMsTxtNamesTheReleaseOnlyWhenItHasOne`,
`TestEachPageShowsPorchsCard`,
`TestPorchsPageSaysWhatItIsAndWhoMadeIt`

### W3 — A table with the same columns is drawn with the same columns

*Enforced in:* `internal/web/assets/app.js`, `internal/web/assets/style.css`

*Guarded by:* `TestEveryCipherTableIsGivenTheSameColumns`,
`TestASuiteNameIsNeverBrokenOnScreen`,
`TestTheCipherTableScrollsInsideItsOwnContainer`,
`TestNothingIsLostOffTheEdgeOnPaper`, `TestTheClassesTheScriptAddsAreStyled`

### W4 — A shipped asset does not carry instructions for editing itself

*Enforced in:* `internal/web/assets/style.css`, `internal/web/assets/app.js`

*Guarded by:* `TestTheAssetsDoNotCarryInstructionsForEditingThemselves`

### W5 — A colour text is set in is legible on the paper it is set on

*Enforced in:* `internal/web/assets/style.css`

*Guarded by:* `TestEveryColourTextIsSetInIsLegible`,
`TestTheRuleColourIsNeverUsedForText`, `TestTheContrastArithmeticIsRight`,
`TestPorchsColourIsNeverAVerdictsColour`,
`TestTheBrandRedIsTheWordmarksAlone`,
`TestNoPageHereIsMarkedAsTheOrganisations`

### W6 — A state is said in words and in colour, never by fading

*Enforced in:* `internal/web/assets/style.css`

*Guarded by:* `TestNoRestingStateIsFadedOut`, `TestTheWorkingStateIsLegible`

### W7 — The furniture is the right size and there is not too much of it

*Enforced in:* `internal/web/assets/style.css`,
`internal/web/assets/index.html`

*Guarded by:* `TestTheFooterLinksAreNotHeldToAProseMeasure`,
`TestTheLandingPageDoesNotStackNoticesUnderTheField`,
`TestTheWordmarkDeclaresATargetFloor`,
`TestTheScannerPageDoesNotRepeatThePrivacyPage`

### W8 — The project's addresses and a check's addresses are different addresses

*Enforced in:* `internal/web.pages`, `internal/web.moved`,
`internal/web.standingIn`, `internal/httpapi.New`

*Guarded by:* `TestTheProjectsPagesStayAtTheRootAndTheChecksDoNot`,
`TestTheRootIsTheFrontPageOrStandsInForTheOverview`,
`TestEveryInternalLinkResolves`, `TestEachCheckCallsItsOwnPaths`,
`TestEachScanPageDeclaresItsCheck`, `TestEachFooterLinksItsOwnSitesDocuments`,
`TestEveryAddressThisProjectSendsOutResolves`,
`TestBothScanPathsAreServedAndNeitherRedirects`,
`TestNeitherScanPathAnswersAGet`, `TestOldPathsRedirect`

### W8a — Porch answers at its own name, and the organisation's are not answered here

The demonstration answers to porch.denyfirst.dev. denyfirst.dev and
mta-sts.denyfirst.dev, which it also answered to from 2026-10-05, are
denyfirst/site's since v0.37.0, at an address of their own, with the
organisation's pages, its contacts and the mail policy for its domain. A
request for either that still reaches this program is answered 421 and
repeats nothing it carried; the addresses Porch's name served the contacts
at lead to denyfirst.dev. An installation is one name, its operator's.

*Enforced in:* `internal/web/hosts.go`, `internal/web.contactsMoved`,
`internal/web.render`, `internal/web.buildPlain`,
`internal/web/assets/layout.html`, `cmd/porchd.run`

*Guarded by:* `TestPorchAnswersAtItsOwnNameAndNotAtTheOrganisations`,
`TestTheOrganisationsNamesAreRefusedWithoutAnEcho`,
`TestAnyOtherNameIsServedEverything`,
`TestEveryPageIsAnsweredAtTheAddressItStates`,
`TestACrawlerIsToldWhatThisDeploymentIs`, `TestEveryPageSaysWhichAddressItIs`,
`TestEveryAddressThisProjectSendsOutResolves`,
`TestTheGateIsInFrontOfEverything`

### W9 — A report fits the screen it is read on

*Enforced in:* `internal/web/assets/style.css`

*Guarded by:* `TestAReportTableFitsAPhone`,
`TestAChainsShortColumnsHoldTheirWordsOnAPhone`,
`TestANotesCountWrapsRatherThanRunningOff`

## Disclosure

### D1 — A reporter can find a way to reach us, and the way is current

security.txt and the key a report is encrypted to are served at denyfirst.dev
by denyfirst/site since v0.37.0, whose tests hold the file's fields, its
expiry, where it sends a reporter and the key's fingerprint. Here, the
demonstration sends the addresses it served them at there, an installation
publishes no contact of ours, and the fingerprint SECURITY.md publishes is
the one Porch's page shows.

*Enforced in:* `internal/web.contactsMoved`, `SECURITY.md`,
`internal/web/assets/porch.html`

*Guarded by:* `TestAnInstallationPublishesNoContactOfOurs`,
`TestTheDemonstrationSendsOurContactsToDenyfirstDev`,
`TestFingerprintAgreesAcrossSources`

### R9a2 — What an issuer says it checked is reported and not graded

*Enforced in:* `internal/certinfo.validationLevel`, shown by `cmd/porch-scan`
and `internal/web/assets/app.js`

*Guarded by:* `TestTheValidationLevelIsNamed`,
`TestACertificateWithNoKnownPolicySaysNothing`,
`TestTheStrongestPolicyIsTheOneNamed`, `TestTheValidationLevelIsNotGraded`,
`TestTheValidationLevelIsOnTheFaceOfTheReport`,
`TestBothFacesOfTheReportShowTheSameFacts`

### R9 — Issuance policy is reported and not graded

*Enforced in:* `internal/dnsclient` for the query,
`internal/policy.DescribeIssuance` for what it means, joined in
`internal/scan.Scan`

*Guarded by:* `TestDescribeIssuanceSeparatesEveryState`,
`TestNotCheckedIsNotAnAccusation`, `TestProvenanceIsAlwaysStated`,
`TestEveryCheckedStateMentionsTransparency`,
`TestNoRecordSaysWhatFollowsFromIt`, `TestIssuanceIsOnTheFaceOfTheReport`,
`TestIssuanceSitsAboveTransparency`,
`TestAnUnfinishedWalkDoesNotClaimNobodyIsRestricted`

### N5 — A resolver's reply is treated as hostile

*Enforced in:* `internal/dnsclient`

*Guarded by:* `TestReplyMustAnswerTheQuestionAsked`,
`TestResponseCodesAreNotAllTheSame`, `TestCompressionPointersCannotLoop`,
`TestMalformedRecordsAreRefused`, `TestQuestionCaseIsRandomised`,
`TestRecordsForAnotherOwnerAreIgnored`, `TestOnlyTheAskedForOwnerIsKept`,
`TestOwnerMatchingIsCaseInsensitive`, `TestCompressedOwnerNamesMatch`,
`TestWhatAZonePublishesAboutItselfIsRead`, `TestAMalformedZoneRecordIsRefused`,
`TestHowAZoneHashesAbsentNamesIsRead`,
`TestAServerAskedDirectlySaysWhatItHoldsAndWhatItIs`,
`TestAServerThatRefusesIsNotAnAnswerAboutTheZone`,
`TestAServerIsDialledThroughTheGuard`, `TestAZoneThatDoesNotExistSaysSo`,
`TestARecordDoesNotHoldOnToTheReply`, `FuzzParseReply`, `FuzzSkipName`

## Supply chain

### S1 — No third-party dependencies

### S2 — Known vulnerabilities block a release

### S3 — The procedure that builds a release is pinned to that release

*Enforced in:* `.github/workflows/build-release.yml`,
`.github/workflows/reproduce.yml`, `scripts/release.ps1`, each with the tag's
own `scripts/build.sh` and no other; `scripts/build.sh` (the Go and the modules
`go.mod` names, and none of the machine's own Go settings); every workflow (a
runner named by its version)

*Guarded by:* `TestABuildUsesOnlyWhatGoModNames`,
`TestEveryRunnerIsNamedByItsVersion`, `TestAReleaseIsTriedWhereItIsSigned`,
and `scripts/test-build.sh`, which CI runs on Linux and on Windows and whose
two answers it compares

### S4 — A published release cannot be replaced by a workflow

*Enforced in:* `.github/workflows/build-release.yml`

### S5 — There is one build command, and it is the one the documents name

*Enforced in:* `scripts/build.sh`, `scripts/release.ps1`, `docs/verify.md`

### S7 — The toolchain is a supported one, and the analysis gates still run

*Enforced in:* `go.mod`, `.github/workflows/security-watch.yml`

*Guarded by:* `TestEveryAnalysisToolIsBuiltByTheModulesToolchain`,
`TestEveryGovulncheckIsTheSameOne`,
`TestTheWatchSaysAVulnerabilityOnlyWhenOneWasFound`,
`TestTheWatchLooksEveryNight`, `TestTheWatchReadsTheNewestReleaseToo`,
`TestTheToolchainIsWatchedWeekly`, and `scripts/test-pins.sh` for the tools
those gates run, which `scripts/pins.sh` compares every week

### S6 — What reaches `main` is what was signed

*Enforced in:* the repository's pull request settings (merge commits only);
`.github/workflows/ci.yml`, the job `Every commit in this pull request is
signed by a known key`, which reads `.github/commit-signers` from `main` and
never from the pull request

*Guarded by:* `TestAPullRequestCannotBringItsOwnSigner`

### S8 — A release is built only from source that passes its own gates

*Enforced in:* `.github/workflows/build-release.yml`, the two `Refuse to stage`
steps

### S9 — A published release is checked, in public, for a signature

*Enforced in:* `.github/workflows/reproduce.yml`, the `Fetch the published
release and check every file against its list`, `Check that the release is
actually signed` and `Check that the tag trusts the same keys` steps;
`scripts/check-release-list.sh`

*Guarded by:* `TestTheReproductionReadsEveryPublishedFile`,
`TestTheReleaseChecksAreRunByCI`, and `scripts/test-release-list.sh`

### S10 — A binary can say which release it is

*Enforced in:* `scripts/build.sh`, `cmd/porch-scan.version`,
`cmd/porchd.version`, `cmd/porch-scan.versionLine`, `cmd/porchd.versionLines`

*Guarded by:* `TestTheBuildScriptStampsTheVersionSymbolThisProgramDefines`,
`TestAnUnstampedBinaryDoesNotClaimAVersion`,
`TestThePolicyVersionIsNotTheReleaseVersion`,
`TestTheVersionNamesEveryRuleSet`, `TestTheServiceVersionNamesEveryRuleSet`

### S11 — A rule set that changes says what changed

*Enforced in:* `internal/policy.Version`, `docs/policy-changes.md`,
`docs/releasing.md`

*Guarded by:* `TestTheChangeLogCoversTheCurrentPolicy`,
`TestTheChangeLogNamesRulesThatExist`,
`TestEveryRuleSetThatShippedNamesItsRelease`

### S12 — A tag cannot be moved or deleted

*Enforced in:* the repository's settings: a ruleset over `v*` tags that
restricts updates and deletions and that nobody can bypass, a second one that
lets only an administrator create such a tag, and immutable releases

### S13 — The release procedure is written down, and its first instruction works

*Enforced in:* `docs/releasing.md`, `scripts/release.ps1`

*Guarded by:* `TestTheSignatureUploadedIsTheOneMadeForThatTag`,
`TestTheReleaseProcedureIsWrittenDown`,
`TestTheDocumentedInvocationIsTheOneThatWorks`,
`TestEveryRunCommandNamesItsRun`, and `scripts/test-publish-block.sh`,
`scripts/test-tag-push.sh` and `scripts/test-main-checks.sh`, which run the
block that publishes and the statements that push a tag and make one

### S14 — A gate goes red for its own subject, and for nothing else

*Enforced in:* `.github/workflows/fuzz.yml`, the classification in the fuzz
step

*Guarded by:* `TestAFuzzTargetThatTriedNothingFails`

### S15 — The deploy is a step with a procedure, not the end of one

*Enforced in:* `docs/releasing.md`, and the private deployment notes

*Guarded by:* `TestTheDeployProcedureIsWrittenDown`,
`TestTheServiceIsNamedByThePathItIsAt`

### S16 — What somebody runs is what they verified

*Enforced in:* `Dockerfile`, `docker-compose.yml`, `docs/self-host.md`,
`cmd/porchd.trustStoreUsable`, `scripts/build.sh` and
`internal/web.pageRelease` (the install names its release, never GitHub's
latest, and checks the signed list is that release's)

*Guarded by:* `TestTheInstallFetchesTheReleaseThatServesThePage`,
`TestOnlyAReleaseNameIsWrittenIntoTheInstall`,
`TestTheGuideNamesTheReleaseItInstalls`,
`TestTheInstallNamesTheReleaseKeysFingerprint`,
`TestTheInstallCarriesTheReleaseKeyAndFailsClosed`,
`TestTheImageHasNoBaseSystem`, `TestTheComposeFileTakesAwayWhatItSays`,
`TestAnEmptyTrustStoreStopsTheServiceStarting`,
`TestSelfHostChecksTheSignatureTheWayVerifyMdDoes`,
`TestEveryCheckOfThisReleaseNamesPorchsNamespace`,
`TestTheSelfHostingPageIsReachableAndItsLinksResolve`

### S17 — The image a server runs is the one the release signed

*Enforced in:* `internal/ociimage`, `scripts/build.sh`, `docker-compose.yml`,
`scripts/release.ps1` (the rebuild and comparison, which always run),
`.github/workflows/build-release.yml`, `.github/workflows/reproduce.yml`,
`internal/web.pageImageDigest`

*Guarded by:* `TestTheComposeFilePinsEveryServiceToTheDigest`,
`TestTheSameBinariesMakeTheSameImage`, `TestTheImageRecordsNoTime`,
`TestADifferenceInTheComparisonSignsNothing`,
`TestTheImageIsTheTwoBinariesAndNothingElse`,
`TestTheImageStartsWhatTheDockerfileStarts`,
`TestTheReleaseImageIsPublishedByDigestAndChecked`,
`TestTheImageIsPushedByDigestAndReadBackExactly`,
`TestARegistryServingOtherBytesFailsTheCheck`,
`TestTheCredentialsGoNowhereButTheRegistry`,
`TestAPushWithoutCredentialsIsRefused`,
`TestThePorchPageShowsTheComposeFileThatShips`,
`TestALayoutIsReadBackAndATamperedOneIsRefused`

### S18 — A newer release is believed only signed, and installed only by its operator

*Enforced in:* `internal/sshsig.Verify`, `internal/updates` (`Checker.Check`,
`verified`, `Namespace`, `checkRedirect`, `LatestVersion`, `Settings`,
`Service.Handler`), `cmd/porchd` (the update service is made only where there
is a gate and no demonstration), `internal/web/assets/app.js`
(`updateCommands`, `releaseNamespace`, `readUpdates`), `docs/self-host.md`

*Guarded by:* `TestAReleaseSignatureVerifies`, `TestEverythingElseIsRefused`,
`TestOnlyAnEd25519KeyIsAKey`, `FuzzVerify`,
`TestTheCompiledKeyIsTheReleaseKey`, `TestOnlyASignedListIsRead`,
`TestTheVersionIsTheOneEveryNameAgreesOn`, `TestNewerComparesReleases`,
`TestARedirectStaysOnGitHub`, `TestCheckingNowIsSpacedAndKeepsWhatVerified`,
`TestTheDailyChoiceIsKeptAndOffByDefault`,
`TestTurningTheDailyCheckOnChecksAtOnce`, `TestACheckIsTheDaysCheck`,
`TestTheHandlerAnswersOnlyItsOwnPages`, `TestTheDemonstrationDoesNotCheck`,
`TestTheUpdateCheckExistsOnlyBehindThePassword`,
`TestTheUpdateCommandsCarryTheReleaseKey`,
`TestTheBannerUsesOnlyAVersionThatIsAReleaseName`,
`TestTheUpdatePartsAreOnTheirPages`, `TestTheBannerSaysWhenItsReleaseWasFound`,
`TestAnOldUpdateIsAskedAgainWhereTheDailyCheckIsOn`,
`TestEachReleaseHasOneNamespace`, `TestAListIsReadOnlyInItsVersionsNamespace`,
`TestTheUpdateCommandsVerifyInTheReleasesNamespace`

### S19 — An installation keeps its compose file and its data, and nothing it fetched to check them

*Enforced in:* `docs/self-host.md` (the install, the upgrade, and the lines
that remove what earlier ones kept), `internal/web/assets/porch.html` (the
install), `internal/web/assets/app.js` (`updateCommands`)

*Guarded by:* `TestTheInstallKeepsOnlyTheComposeFile`,
`TestAnUpdateLeavesOnlyTheComposeFileAndTheData`,
`TestWhatEarlierLinesLeftIsRemoved`,
`TestTheUpdateCommandsLeaveNothingBehind`,
`TestAServerHoldsTheReleaseAndNothingElse`,
`TestTheUpdateLinesStartWhereTheInstallIsAndOnlyThere`,
`TestADroppedDownloadIsTriedAgain`, `TestTheUpdateDownloadIsTheGuides`

### S20 — A release is cut from the maintainer's tag, and only the tag's own files run where the key is

*Enforced in:* `scripts/check-release-tag.sh`; the `Check the release tag` job
of `.github/workflows/build-release.yml` and `.github/workflows/reproduce.yml`,
which holds no token and is the only one that runs `main`'s code;
`scripts/release.ps1`, which runs the tag's own copy from a checkout holding
the tag and nothing else, not even a file git hides or a change git was told
not to look at

*Guarded by:* `TestTheTagIsCheckedInAJobWithNothingToTake`,
`TestATagsCharactersAreCheckedBeforeItsPattern`,
`TestOnlyTheTagsOwnFilesRunWhereTheKeyIs`,
`TestTheReleaseChecksAreRunByCI`, `TestAReleaseIsTriedWhereItIsSigned`,
`scripts/test-release-tag.sh` and `scripts/test-release-script.sh`

### S21 — A red check on `main` is said out loud, and no release is cut over it

*Enforced in:* `.github/workflows/main-checks.yml`, `scripts/main-checks.sh`,
`scripts/main-checks-issue.sh`, and the statement in `docs/releasing.md` that
makes a tag

*Guarded by:* `TestEveryCheckOnMainIsWatched`,
`TestWhatAReleaseCuresIsNamedAsItIs`, `TestEachMergeKeepsItsOwnRun`, and
`scripts/test-main-checks.sh`

---

## Known gaps

Listed rather than hidden. A gap closed in code stays here until somebody
removes it, so a stale entry is a bug in this page.

- **Transparency receipts are judged by one browser's policy.** R3c.
  Chrome's, against the dated list this build carries. Other browsers count
  by rules of their own.
- **A stapled response's responder is not checked for revocation.** R3b.
  RFC 6960 lets an issuer waive it, and most do.
- **Revocation cannot be seen for a certificate that names neither a list nor
  a responder.** R3a. Nobody can see it, and the report says so.
- **The per-target limit still answers at its edge.** A9. A host checked many
  times in a window can be seen to be busy. That is a fact about load, not
  about a person.
- **Truncation defends enumeration, not confirmation.** A bucket identifier
  cannot be turned back into a name, but somebody who already suspects a name
  can test it.
- **`scan_failed` cannot be reached.** A7. The branch is defensive, and
  `TestEveryRefusalCodeCanBeProduced` names it.
- **A refused version and a version with no suite in common look the same.**
  R12. Both answer with a handshake failure, and the report says so.
- **Five grading rules cannot fire through this front end.** R15.
  `cipher.no-encryption`, `cipher.md5`, `version.unknown`,
  `cipher.unrecognised` and `cipher.not-current-practice`. The rules are
  correct; they are not coverage.
- **A lookalike alphabet is reported, not resolved.** R10. A name mixing
  Latin, Cyrillic or Greek raises a note. A name written wholly in one script
  that looks like a name in another raises nothing.
- **Four commits on `main` carry no signature.** S6. `1fdf674`, `cc163a3`,
  `01fc49f`, `7cd2cfa` were rebase-merged. The signed originals are the tag
  `signed/2026-08-20-docs-and-build`, with identical trees.
- **Each address of a name gets one handshake, not a full scan.** Up to
  eight addresses are asked alike. A machine that differs only in what else it
  would accept, behind the same preferred answer, looks identical.
- **The hosts a proven domain names have no budget of their own** (A05). Its
  exchangers and the revocation lists its certificates name are reached as a
  mail server or a browser would reach them. A per-exchanger budget, and
  fetching a list only for a chain that reaches a trusted root, each change
  what a report says and wait for a rule-set version.
- **One reader is not an audit.** Every file has been read, by the people who
  wrote it. That is not an independent review.
- **Prose drifts.** A test can only check the sentences somebody pinned.
  Where a claim can be pinned to a type rather than a phrase, it is.
