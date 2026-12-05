# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: Lufox Digital GmbH

ARG BASE_IMAGE
FROM $BASE_IMAGE

# Upgrade PHP to the latest patch version (newer than the DDEV base image ships).
# During an image build there is no service manager, so the php*-fpm postinst's
# attempt to (re)start the FPM service makes dpkg fail (exit 100) and aborts the
# whole dist-upgrade. A policy-rc.d returning 101 tells the package scripts to
# skip service (re)starts during the build; DDEV starts php-fpm itself at runtime.
# Preserve any policy-rc.d shipped by the base image: back it up first and restore
# it afterwards, only removing our own injected copy when there was none.
RUN if [ -f /usr/sbin/policy-rc.d ]; then cp -a /usr/sbin/policy-rc.d /usr/sbin/policy-rc.d.orig; fi && \
    printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d && chmod 0755 /usr/sbin/policy-rc.d && \
    DEBIAN_FRONTEND=noninteractive apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get dist-upgrade -y \
        -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" && \
    if [ -f /usr/sbin/policy-rc.d.orig ]; then mv /usr/sbin/policy-rc.d.orig /usr/sbin/policy-rc.d; else rm -f /usr/sbin/policy-rc.d; fi && \
    rm -rf /var/lib/apt/lists/*

ENV EXTENSION_KEY "nr_vault"
ENV DDEV_SITENAME "nr-vault"
ENV GITHUB_URL "https://github.com/lufox-digital/t3x-nr-vault"

# Remove default Apache index.html and create PHP-based landing page with Lufox branding
RUN rm -f /var/www/html/index.html
RUN cat > /var/www/html/index.php << 'PHPEOF'
<?php
$gitInfoFile = '/var/www/html/.git-info.json';
$gitInfo = file_exists($gitInfoFile) ? json_decode(file_get_contents($gitInfoFile), true) : [];
$gitBranch = $gitInfo['branch'] ?? 'unknown';
$gitCommit = $gitInfo['commit'] ?? 'unknown';
$prNumber = isset($gitInfo['pr']) && $gitInfo['pr'] !== 'unknown' && $gitInfo['pr'] !== 'none' ? $gitInfo['pr'] : null;
$githubUrl = 'https://github.com/lufox-digital/t3x-nr-vault';
$branchUrl = $githubUrl && $gitBranch !== 'unknown' ? $githubUrl . '/tree/' . urlencode($gitBranch) : null;
$prUrl = $githubUrl && $prNumber ? $githubUrl . '/pull/' . $prNumber : null;
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="color-scheme" content="light dark">
    <title>EXT:nr_vault - Development Environment</title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Manrope:wght@600;700;800&family=IBM+Plex+Sans:wght@400;500;600&family=IBM+Plex+Mono:wght@500&display=swap" rel="stylesheet">
    <style>
        /* Lufox design tokens (lufox-branding skill, templates/styles.css) */
        :root {
            --lx-surface-100: #F5F3EE;
            --lx-surface-000: #FFFFFF;
            --lx-ink: #15171C;
            --lx-ink-muted: #3D4048;
            --lx-ink-subtle: #5F626A;
            --lx-line: #15171C1F;
            --lx-brand-blue: #2563EB;
            --lx-brand-blue-light: #60A5FA;
            --lx-on-blue: #FFFFFF;
            --lx-focus-ring: #2563EB;
            --lx-footer-bg: #15171C;
            --lx-footer-ink: #F5F3EE;
            --lx-footer-subtle: #9A9DA4;
            --lx-font-display: Manrope, "Helvetica Neue", Arial, sans-serif;
            --lx-font-text: "IBM Plex Sans", system-ui, sans-serif;
            --lx-font-mono: "IBM Plex Mono", ui-monospace, monospace;
            --lx-radius-sm: 4px;
            --spacing-sm: 12px;
            --spacing-md: 16px;
            --spacing-lg: 24px;
            --spacing-xl: 32px;
            --spacing-xxl: 48px;
        }
        @media (prefers-color-scheme: dark) {
            :root {
                --lx-surface-100: #15171C;
                --lx-surface-000: #1F2228;
                --lx-ink: #F5F3EE;
                --lx-ink-muted: #C5C7CC;
                --lx-ink-subtle: #9A9DA4;
                --lx-line: #F5F3EE29;
                --lx-focus-ring: #60A5FA;
            }
        }
        *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            font-family: var(--lx-font-text);
            font-size: 16px;
            line-height: 1.6;
            color: var(--lx-ink);
            background: var(--lx-surface-100);
            min-height: 100vh;
            display: flex;
            flex-direction: column;
            -webkit-font-smoothing: antialiased;
        }
        h1, h2, h3, h4 { font-family: var(--lx-font-display); font-weight: 700; letter-spacing: -.015em; color: var(--lx-ink); }
        a { color: var(--lx-ink); text-decoration: underline; text-underline-offset: 3px; }
        a:hover { color: var(--lx-brand-blue); }
        a:focus-visible { outline: 2px solid var(--lx-focus-ring); outline-offset: 3px; }

        /* Header */
        .header {
            max-width: 1200px;
            margin: 0 auto;
            width: 100%;
            padding: var(--spacing-xl) var(--spacing-lg) 0;
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: var(--spacing-md);
        }
        .logo { height: 32px; width: auto; display: block; }
        .logo-dark { display: none; }
        @media (prefers-color-scheme: dark) {
            .logo-light { display: none; }
            .logo-dark { display: block; }
        }
        .page-title {
            max-width: 1200px;
            margin: 0 auto;
            width: 100%;
            padding: var(--spacing-xxl) var(--spacing-lg) 0;
        }
        .page-title h1 { font-size: clamp(2rem, 4vw, 3rem); font-weight: 800; letter-spacing: -.03em; line-height: 1.12; }
        .git-info {
            font-size: 0.875rem;
            color: var(--lx-ink-muted);
            padding: 6px 12px;
            background: var(--lx-surface-000);
            border-radius: var(--lx-radius-sm);
        }
        .git-info a { font-weight: 600; }

        /* Main */
        main {
            flex: 1;
            max-width: 1200px;
            margin: 0 auto;
            padding: var(--spacing-xl) var(--spacing-lg) var(--spacing-xxl);
            width: 100%;
        }
        .cards {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
            gap: var(--spacing-lg);
        }
        .card {
            background: var(--lx-surface-000);
            border-radius: var(--lx-radius-sm);
            padding: var(--spacing-xl);
            display: flex;
            flex-direction: column;
            gap: var(--spacing-md);
        }
        .card h3 { font-size: 1.5rem; line-height: 1.25; }
        .card p { color: var(--lx-ink-muted); }
        code {
            background: var(--lx-surface-100);
            padding: 2px 6px;
            border-radius: var(--lx-radius-sm);
            font-size: 0.9em;
            font-family: var(--lx-font-mono);
        }

        /* Roll button: a fill rises from below, the label rolls up */
        .lx-btn { position: relative; isolation: isolate; display: inline-flex; align-items: center; overflow: hidden; min-height: 44px; padding: 14px 24px; border: 0; border-radius: var(--lx-radius-sm); font: 600 16px/1.25 var(--lx-font-text); text-decoration: none; white-space: nowrap; cursor: pointer; background: var(--lx-btn-bg); color: var(--lx-btn-ink); }
        .lx-btn:hover { color: var(--lx-btn-ink); }
        .lx-btn__fill { position: absolute; inset: -1px; z-index: -1; background: var(--lx-btn-fill); transform: translateY(101%); transition: transform .45s cubic-bezier(.7,0,.2,1); }
        .lx-btn__mask { display: block; height: 1.25em; overflow: hidden; }
        .lx-btn__roll { display: block; transition: transform .45s cubic-bezier(.7,0,.2,1); }
        .lx-btn__roll > span { display: block; }
        .lx-btn__roll > span + span { color: var(--lx-btn-fill-ink); }
        .lx-btn:hover .lx-btn__fill, .lx-btn:focus-visible .lx-btn__fill { transform: translateY(0); }
        .lx-btn:hover .lx-btn__roll, .lx-btn:focus-visible .lx-btn__roll { transform: translateY(-1.25em); }
        .lx-btn:focus-visible { outline: 2px solid var(--lx-focus-ring); outline-offset: 3px; }
        .lx-btn--blue { --lx-btn-bg: var(--lx-brand-blue); --lx-btn-ink: var(--lx-on-blue); --lx-btn-fill: var(--lx-ink); --lx-btn-fill-ink: var(--lx-surface-100); }
        .lx-btn--dark { --lx-btn-bg: var(--lx-ink); --lx-btn-ink: var(--lx-surface-100); --lx-btn-fill: var(--lx-brand-blue); --lx-btn-fill-ink: var(--lx-on-blue); }
        @media (prefers-reduced-motion: reduce) {
            .lx-btn__fill, .lx-btn__roll { transition: none; }
        }
        .links { display: flex; gap: var(--spacing-sm); flex-wrap: wrap; margin-top: auto; }

        /* Info sections */
        .info {
            background: var(--lx-surface-000);
            border-radius: var(--lx-radius-sm);
            padding: var(--spacing-xl);
            margin-top: var(--spacing-lg);
        }
        .info h3 { font-size: 1.25rem; margin-bottom: var(--spacing-md); }
        .info table { width: 100%; border-collapse: collapse; }
        .info td { padding: 8px 0; border-bottom: 1px solid var(--lx-line); color: var(--lx-ink-muted); }
        .info td:first-child { font-weight: 600; width: 180px; color: var(--lx-ink); }
        .info tr:last-child td { border-bottom: none; }

        /* Footer on the dark surface */
        .footer {
            background: var(--lx-footer-bg);
            color: var(--lx-footer-ink);
            padding: var(--spacing-xl) var(--spacing-lg);
            margin-top: auto;
        }
        .footer-inner {
            max-width: 1200px;
            margin: 0 auto;
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            justify-content: space-between;
            gap: var(--spacing-md);
        }
        .footer .logo { height: 24px; }
        .footer-legal { display: flex; flex-wrap: wrap; gap: var(--spacing-md); font-size: 0.875rem; color: var(--lx-footer-subtle); }
        .footer a { color: var(--lx-footer-subtle); }
        .footer a:hover { color: var(--lx-brand-blue-light); }
        .footer a:focus-visible { outline-color: var(--lx-brand-blue-light); }

        @media (max-width: 768px) {
            .header { flex-direction: column; align-items: flex-start; }
        }
    </style>
</head>
<body>
    <header class="header">
        <a href="https://www.lufox.de/" target="_blank" rel="noopener">
            <svg class="logo logo-light" role="img" aria-label="Lufox Digital GmbH" xmlns="http://www.w3.org/2000/svg" width="1340" height="335" viewBox="134.3 94.6 1340.4 335.4"><path fill="#000000" d="M220.4742,401.2969l32.4265,27.209c1.0806.9067,2.4461,1.4037,3.8567,1.4037h44.1891c1.4106,0,2.7761-.497,3.8567-1.4037l112.4702-94.3735c2.1456-1.8003.8725-5.2981-1.9284-5.2981h-111.8068c-1.4106,0-2.7761.497-3.8567,1.4037l-79.2073,66.4626c-1.4289,1.1989-1.4289,3.3973,0,4.5963h0Z"></path><path fill="#2563EB" d="M423.4276,97.6833c0-2.5488-2.9774-3.9365-4.9293-2.2974l-111.5565,93.6793c-1.0808.9077-2.4471,1.4052-3.8585,1.4052h-48.4146c-1.4114,0-2.7776-.4976-3.8585-1.4052l-111.5565-93.6793c-1.9519-1.6391-4.9293-.2515-4.9293,2.2974v228.5812c0,1.7736.7847,3.4562,2.1433,4.5963l57.9059,48.5887c1.1152.9359,2.7415.9359,3.8567,0l194.6676-163.345h-.0319l28.486-23.9026c1.3425-1.1264,2.0772-2.89,2.0752-4.9809l-.0172-17.6837h.0172v-71.854h.0004,0Z"></path><path fill="#000000" d="M557.3377,398.7805V132.1619h50.361v219.5899h114.7947v47.0287h-165.1559.0002Z"></path><path fill="#000000" d="M818.4426,399.3166c-15.0308,0-27.2824-2.5822-36.7484-7.7412-9.4708-5.1578-16.8384-11.6996-22.103-19.6204-5.268-7.9197-9.0263-16.1699-11.2731-24.7509-2.2499-8.5784-3.6119-16.4083-4.0832-23.4905-.4744-7.0798-.7101-12.2401-.7101-15.4805v-109.0837h48.9995v91.803c0,4.4416.2363,10.1117.7089,17.0111.4727,6.9019,1.9545,13.8319,4.4383,20.7906,2.4862,6.9612,6.5394,12.7805,12.1616,17.4603,5.6197,4.68,13.5821,7.0197,23.8792,7.0197,4.1403,0,8.5787-.6576,13.3144-1.9792,4.7313-1.3192,9.1695-3.8711,13.315-7.6513,4.1403-3.7802,7.5437-9.3597,10.2071-16.7403s3.994-17.069,3.994-29.0702l27.6958,13.3201c0,15.362-3.0796,29.7622-9.231,43.2015-6.1566,13.4407-15.4185,24.3004-27.7858,32.5808-12.3672,8.2802-27.9597,12.421-46.779,12.421v.0004h-.0002v-.0003h0ZM880.5786,399.2774v-66.1793h-6.0359v-133.4662h48.6444v199.6454h-42.6085Z"></path><path fill="#000000" d="M955.7965,239.0457v-38.8814h128.1254v38.8814h-128.1254ZM989.9674,398.7805v-195.6664c0-4.9697.1198-10.6071.3643-16.912.2408-6.3022,1.2418-12.667,3.0005-19.0943,1.7561-6.4239,5.0001-12.2429,9.7277-17.4573,6.0617-6.7877,12.6387-11.4245,19.7316-13.9107,7.0916-2.4837,13.97-3.8189,20.6393-4.0009,6.6653-.1816,12.3652-.273,17.093-.273h24.3672v40.0066h-22.5481c-7.7596,0-13.5201,1.9719-17.2758,5.9103-3.7596,3.9404-5.6379,8.6372-5.6379,14.093v207.3046h-49.4619Z"></path><path fill="#000000" d="M1185.7528,399.1749c-18.4122,0-34.5631-4.2092-48.4554-12.6227-13.8934-8.4146-24.7107-20.0291-32.4452-34.8444-7.7385-14.8117-11.6064-31.8438-11.6064-51.0972,0-19.4806,3.9525-36.6295,11.8601-51.4443,7.9052-14.8117,18.8069-26.3704,32.6991-34.6706,13.8934-8.3002,29.8752-12.4506,47.948-12.4506,18.4097,0,34.5902,4.2099,48.5411,12.6232,13.9486,8.4166,24.8208,20.0323,32.6144,34.8439,7.7936,14.8148,11.691,31.8474,11.691,51.0984,0,19.3673-3.9268,36.4581-11.7756,51.271-7.8512,14.8141-18.7505,26.3999-32.6991,34.757-13.951,8.3572-30.0739,12.5363-48.3719,12.5363h0ZM1185.7528,355.2527c14.7955,0,25.8381-5.1011,33.123-15.3033s10.9287-23.314,10.9287-39.339c0-16.6004-3.7014-29.8559-11.0978-39.7724-7.3989-9.9132-18.3829-14.8711-32.954-14.8711-10.0535,0-18.2982,2.3073-24.7365,6.9168-6.438,4.6127-11.2106,11.0102-14.3162,19.1948-3.1082,8.1864-4.6597,17.6974-4.6597,28.5319,0,16.7168,3.699,30.0012,11.0978,39.8581,7.3966,9.8557,18.2688,14.7842,32.6144,14.7842h.0002-.0001Z"></path><path fill="#000000" d="M1276.3661,398.7805l70.4316-100.4114-68.9718-98.2048h58.3899l39.4117,58.8492,38.6832-58.8492h58.3899l-68.9731,98.205,70.7974,100.4114h-58.3885l-40.5087-61.0568-40.8717,61.0568h-58.3899v-.0002Z"></path></svg>
            <svg class="logo logo-dark" role="img" aria-label="Lufox Digital GmbH" xmlns="http://www.w3.org/2000/svg" width="1340" height="335" viewBox="134.3 94.6 1340.4 335.4"><path fill="#FFFFFF" d="M220.4742,401.2969l32.4265,27.209c1.0806.9067,2.4461,1.4037,3.8567,1.4037h44.1891c1.4106,0,2.7761-.497,3.8567-1.4037l112.4702-94.3735c2.1456-1.8003.8725-5.2981-1.9284-5.2981h-111.8068c-1.4106,0-2.7761.497-3.8567,1.4037l-79.2073,66.4626c-1.4289,1.1989-1.4289,3.3973,0,4.5963h0Z"></path><path fill="#2563EB" d="M423.4276,97.6833c0-2.5488-2.9774-3.9365-4.9293-2.2974l-111.5565,93.6793c-1.0808.9077-2.4471,1.4052-3.8585,1.4052h-48.4146c-1.4114,0-2.7776-.4976-3.8585-1.4052l-111.5565-93.6793c-1.9519-1.6391-4.9293-.2515-4.9293,2.2974v228.5812c0,1.7736.7847,3.4562,2.1433,4.5963l57.9059,48.5887c1.1152.9359,2.7415.9359,3.8567,0l194.6676-163.345h-.0319l28.486-23.9026c1.3425-1.1264,2.0772-2.89,2.0752-4.9809l-.0172-17.6837h.0172v-71.854h.0004Z"></path><path fill="#FFFFFF" d="M557.3377,398.7805V132.1619h50.361v219.5899h114.7947v47.0287h-165.1559.0002Z"></path><path fill="#FFFFFF" d="M818.4426,399.3166c-15.0308,0-27.2824-2.5822-36.7484-7.7412-9.4708-5.1578-16.8384-11.6996-22.103-19.6204-5.268-7.9197-9.0263-16.1699-11.2731-24.7509-2.2499-8.5784-3.6119-16.4083-4.0832-23.4905-.4744-7.0798-.7101-12.2401-.7101-15.4805v-109.0837h48.9995v91.803c0,4.4416.2363,10.1117.7089,17.0111.4727,6.9019,1.9545,13.8319,4.4383,20.7906,2.4862,6.9612,6.5394,12.7805,12.1616,17.4603,5.6197,4.68,13.5821,7.0197,23.8792,7.0197,4.1403,0,8.5787-.6576,13.3144-1.9792,4.7313-1.3192,9.1695-3.8711,13.315-7.6513,4.1403-3.7802,7.5437-9.3597,10.2071-16.7403s3.994-17.069,3.994-29.0702l27.6958,13.3201c0,15.362-3.0796,29.7622-9.231,43.2015-6.1566,13.4407-15.4185,24.3004-27.7858,32.5808-12.3672,8.2802-27.9597,12.421-46.779,12.421v.0004h-.0002v-.0003ZM880.5786,399.2774v-66.1793h-6.0359v-133.4662h48.6444v199.6454h-42.6085Z"></path><path fill="#FFFFFF" d="M955.7965,239.0457v-38.8814h128.1254v38.8814h-128.1254ZM989.9674,398.7805v-195.6664c0-4.9697.1198-10.6071.3643-16.912.2408-6.3022,1.2418-12.667,3.0005-19.0943,1.7561-6.4239,5.0001-12.2429,9.7277-17.4573,6.0617-6.7877,12.6387-11.4245,19.7316-13.9107,7.0916-2.4837,13.97-3.8189,20.6393-4.0009,6.6653-.1816,12.3652-.273,17.093-.273h24.3672v40.0066h-22.5481c-7.7596,0-13.5201,1.9719-17.2758,5.9103-3.7596,3.9404-5.6379,8.6372-5.6379,14.093v207.3046h-49.4619Z"></path><path fill="#FFFFFF" d="M1185.7528,399.1749c-18.4122,0-34.5631-4.2092-48.4554-12.6227-13.8934-8.4146-24.7107-20.0291-32.4452-34.8444-7.7385-14.8117-11.6064-31.8438-11.6064-51.0972,0-19.4806,3.9525-36.6295,11.8601-51.4443,7.9052-14.8117,18.8069-26.3704,32.6991-34.6706,13.8934-8.3002,29.8752-12.4506,47.948-12.4506,18.4097,0,34.5902,4.2099,48.5411,12.6232,13.9486,8.4166,24.8208,20.0323,32.6144,34.8439,7.7936,14.8148,11.691,31.8474,11.691,51.0984,0,19.3673-3.9268,36.4581-11.7756,51.271-7.8512,14.8141-18.7505,26.3999-32.6991,34.757-13.951,8.3572-30.0739,12.5363-48.3719,12.5363h0ZM1185.7528,355.2527c14.7955,0,25.8381-5.1011,33.123-15.3033s10.9287-23.314,10.9287-39.339c0-16.6004-3.7014-29.8559-11.0978-39.7724-7.3989-9.9132-18.3829-14.8711-32.954-14.8711-10.0535,0-18.2982,2.3073-24.7365,6.9168-6.438,4.6127-11.2106,11.0102-14.3162,19.1948-3.1082,8.1864-4.6597,17.6974-4.6597,28.5319,0,16.7168,3.699,30.0012,11.0978,39.8581,7.3966,9.8557,18.2688,14.7842,32.6144,14.7842h.0002-.0001Z"></path><path fill="#FFFFFF" d="M1276.3661,398.7805l70.4316-100.4114-68.9718-98.2048h58.3899l39.4117,58.8492,38.6832-58.8492h58.3899l-68.9731,98.205,70.7974,100.4114h-58.3885l-40.5087-61.0568-40.8717,61.0568h-58.3899v-.0002Z"></path></svg>
        </a>
        <?php if ($gitBranch !== 'unknown' || $prNumber): ?>
        <div class="git-info">
            <?php if ($branchUrl): ?>
                <a href="<?= htmlspecialchars($branchUrl) ?>" target="_blank"><?= htmlspecialchars($gitBranch) ?></a>
                <?php if ($gitCommit !== 'unknown'): ?> @ <?= htmlspecialchars($gitCommit) ?><?php endif; ?>
            <?php endif; ?>
            <?php if ($prUrl): ?> | <a href="<?= htmlspecialchars($prUrl) ?>" target="_blank">PR #<?= htmlspecialchars($prNumber) ?></a><?php endif; ?>
        </div>
        <?php endif; ?>
    </header>

    <section class="page-title">
        <h1>EXT:nr_vault Development</h1>
    </section>

    <main>
        <div class="cards">
            <div class="card">
                <h3>TYPO3 v14 Backend</h3>
                <p>Access the TYPO3 backend to test the nr_vault extension.</p>
                <div class="links">
                    <a href="https://v14.nr-vault.ddev.site/" class="lx-btn lx-btn--blue"><span class="lx-btn__fill" aria-hidden="true"></span><span class="lx-btn__mask"><span class="lx-btn__roll"><span>Frontend</span><span aria-hidden="true">Frontend</span></span></span></a>
                    <a href="https://v14.nr-vault.ddev.site/typo3/" class="lx-btn lx-btn--blue"><span class="lx-btn__fill" aria-hidden="true"></span><span class="lx-btn__mask"><span class="lx-btn__roll"><span>Backend</span><span aria-hidden="true">Backend</span></span></span></a>
                </div>
            </div>

            <div class="card">
                <h3>Documentation</h3>
                <p>Extension documentation rendered from <code>Documentation/</code>.</p>
                <div class="links">
                    <a href="https://docs.nr-vault.ddev.site/" class="lx-btn lx-btn--dark"><span class="lx-btn__fill" aria-hidden="true"></span><span class="lx-btn__mask"><span class="lx-btn__roll"><span>View Docs</span><span aria-hidden="true">View Docs</span></span></span></a>
                </div>
            </div>

            <div class="card">
                <h3>GitHub Repository</h3>
                <p>Source code, issues, and pull requests.</p>
                <div class="links">
                    <a href="https://github.com/lufox-digital/t3x-nr-vault" class="lx-btn lx-btn--blue"><span class="lx-btn__fill" aria-hidden="true"></span><span class="lx-btn__mask"><span class="lx-btn__roll"><span>View on GitHub</span><span aria-hidden="true">View on GitHub</span></span></span></a>
                </div>
            </div>
        </div>
        <div class="info">
            <h3>Credentials</h3>
            <table>
                <tr><td>Username</td><td><code>admin</code></td></tr>
                <tr><td>Password</td><td><code>Joh316!!</code></td></tr>
            </table>
        </div>

        <div class="info">
            <h3>Quick Reference</h3>
            <table>
                <tr><td>Extension Key</td><td><code>nr_vault</code></td></tr>
                <tr><td>Package</td><td><code>netresearch/nr-vault</code></td></tr>
                <tr><td>PHP Version</td><td>8.5+</td></tr>
                <tr><td>TYPO3 Version</td><td>14.x</td></tr>
            </table>
        </div>

        <div class="info">
            <h3>Make Commands</h3>
            <table>
                <tr><td><code>make up</code></td><td>Start environment, install TYPO3, render docs</td></tr>
                <tr><td><code>make test</code></td><td>Run all tests</td></tr>
                <tr><td><code>make ci</code></td><td>Run all CI checks</td></tr>
                <tr><td><code>make docs</code></td><td>Render documentation</td></tr>
                <tr><td><code>make shell</code></td><td>Open shell in container</td></tr>
            </table>
        </div>
    </main>

    <footer class="footer">
        <div class="footer-inner">
            <svg class="logo" role="img" aria-label="Lufox Digital GmbH" xmlns="http://www.w3.org/2000/svg" width="1340" height="335" viewBox="134.3 94.6 1340.4 335.4"><path fill="#FFFFFF" d="M220.4742,401.2969l32.4265,27.209c1.0806.9067,2.4461,1.4037,3.8567,1.4037h44.1891c1.4106,0,2.7761-.497,3.8567-1.4037l112.4702-94.3735c2.1456-1.8003.8725-5.2981-1.9284-5.2981h-111.8068c-1.4106,0-2.7761.497-3.8567,1.4037l-79.2073,66.4626c-1.4289,1.1989-1.4289,3.3973,0,4.5963h0Z"></path><path fill="#2563EB" d="M423.4276,97.6833c0-2.5488-2.9774-3.9365-4.9293-2.2974l-111.5565,93.6793c-1.0808.9077-2.4471,1.4052-3.8585,1.4052h-48.4146c-1.4114,0-2.7776-.4976-3.8585-1.4052l-111.5565-93.6793c-1.9519-1.6391-4.9293-.2515-4.9293,2.2974v228.5812c0,1.7736.7847,3.4562,2.1433,4.5963l57.9059,48.5887c1.1152.9359,2.7415.9359,3.8567,0l194.6676-163.345h-.0319l28.486-23.9026c1.3425-1.1264,2.0772-2.89,2.0752-4.9809l-.0172-17.6837h.0172v-71.854h.0004Z"></path><path fill="#FFFFFF" d="M557.3377,398.7805V132.1619h50.361v219.5899h114.7947v47.0287h-165.1559.0002Z"></path><path fill="#FFFFFF" d="M818.4426,399.3166c-15.0308,0-27.2824-2.5822-36.7484-7.7412-9.4708-5.1578-16.8384-11.6996-22.103-19.6204-5.268-7.9197-9.0263-16.1699-11.2731-24.7509-2.2499-8.5784-3.6119-16.4083-4.0832-23.4905-.4744-7.0798-.7101-12.2401-.7101-15.4805v-109.0837h48.9995v91.803c0,4.4416.2363,10.1117.7089,17.0111.4727,6.9019,1.9545,13.8319,4.4383,20.7906,2.4862,6.9612,6.5394,12.7805,12.1616,17.4603,5.6197,4.68,13.5821,7.0197,23.8792,7.0197,4.1403,0,8.5787-.6576,13.3144-1.9792,4.7313-1.3192,9.1695-3.8711,13.315-7.6513,4.1403-3.7802,7.5437-9.3597,10.2071-16.7403s3.994-17.069,3.994-29.0702l27.6958,13.3201c0,15.362-3.0796,29.7622-9.231,43.2015-6.1566,13.4407-15.4185,24.3004-27.7858,32.5808-12.3672,8.2802-27.9597,12.421-46.779,12.421v.0004h-.0002v-.0003ZM880.5786,399.2774v-66.1793h-6.0359v-133.4662h48.6444v199.6454h-42.6085Z"></path><path fill="#FFFFFF" d="M955.7965,239.0457v-38.8814h128.1254v38.8814h-128.1254ZM989.9674,398.7805v-195.6664c0-4.9697.1198-10.6071.3643-16.912.2408-6.3022,1.2418-12.667,3.0005-19.0943,1.7561-6.4239,5.0001-12.2429,9.7277-17.4573,6.0617-6.7877,12.6387-11.4245,19.7316-13.9107,7.0916-2.4837,13.97-3.8189,20.6393-4.0009,6.6653-.1816,12.3652-.273,17.093-.273h24.3672v40.0066h-22.5481c-7.7596,0-13.5201,1.9719-17.2758,5.9103-3.7596,3.9404-5.6379,8.6372-5.6379,14.093v207.3046h-49.4619Z"></path><path fill="#FFFFFF" d="M1185.7528,399.1749c-18.4122,0-34.5631-4.2092-48.4554-12.6227-13.8934-8.4146-24.7107-20.0291-32.4452-34.8444-7.7385-14.8117-11.6064-31.8438-11.6064-51.0972,0-19.4806,3.9525-36.6295,11.8601-51.4443,7.9052-14.8117,18.8069-26.3704,32.6991-34.6706,13.8934-8.3002,29.8752-12.4506,47.948-12.4506,18.4097,0,34.5902,4.2099,48.5411,12.6232,13.9486,8.4166,24.8208,20.0323,32.6144,34.8439,7.7936,14.8148,11.691,31.8474,11.691,51.0984,0,19.3673-3.9268,36.4581-11.7756,51.271-7.8512,14.8141-18.7505,26.3999-32.6991,34.757-13.951,8.3572-30.0739,12.5363-48.3719,12.5363h0ZM1185.7528,355.2527c14.7955,0,25.8381-5.1011,33.123-15.3033s10.9287-23.314,10.9287-39.339c0-16.6004-3.7014-29.8559-11.0978-39.7724-7.3989-9.9132-18.3829-14.8711-32.954-14.8711-10.0535,0-18.2982,2.3073-24.7365,6.9168-6.438,4.6127-11.2106,11.0102-14.3162,19.1948-3.1082,8.1864-4.6597,17.6974-4.6597,28.5319,0,16.7168,3.699,30.0012,11.0978,39.8581,7.3966,9.8557,18.2688,14.7842,32.6144,14.7842h.0002-.0001Z"></path><path fill="#FFFFFF" d="M1276.3661,398.7805l70.4316-100.4114-68.9718-98.2048h58.3899l39.4117,58.8492,38.6832-58.8492h58.3899l-68.9731,98.205,70.7974,100.4114h-58.3885l-40.5087-61.0568-40.8717,61.0568h-58.3899v-.0002Z"></path></svg>
            <div class="footer-legal">
                <span>&copy; <?= date('Y') ?> Lufox Digital GmbH</span>
                <a href="https://www.lufox.de/impressum/" target="_blank" rel="noopener">Impressum</a>
                <a href="https://www.lufox.de/datenschutz/" target="_blank" rel="noopener">Datenschutz</a>
            </div>
        </div>
    </footer>
</body>
</html>
PHPEOF

RUN mkdir -p /var/www/html/v14/public/typo3
RUN echo "<h1>Run this first</h1><code>ddev install-v14</code>" > /var/www/html/v14/public/index.html
RUN echo "<h1>Run this first</h1><code>ddev install-v14</code>" > /var/www/html/v14/public/typo3/index.html

ARG uid
ARG gid
RUN chown -R $uid:$gid /var/www/html
