(() => {
  const SHOTS = [
    {
      src: 'assets/screenshots/overview.png',
      url: 'console.internal.lan — Overview',
      title: 'Fleet Overview & Health',
      desc: 'Real-time KPIs for connected endpoints, active sessions, unattended grants, 24h alarms, 14/30/90-day session trends, OS distribution, and agent version rollout.',
    },
    {
      src: 'assets/screenshots/devices.png',
      url: 'console.internal.lan — Devices',
      title: 'Device Fleet & Active Sessions',
      desc: 'Filterable endpoint table with group/status chips, version posture, active attended and unattended sessions drawer, and quick Viewer / Stop & Purge actions.',
    },
    {
      src: 'assets/screenshots/unattended.png',
      url: 'console.internal.lan — Unattended Support',
      title: 'Governed Unattended Access',
      desc: 'Admin-predefined unattended servers alongside user-approved editable maintenance windows with dual anti-self-approval gates and Approving-User Guard.',
    },
    {
      src: 'assets/screenshots/policies.png',
      url: 'console.internal.lan — Policies',
      title: 'CyFun® Policies & Strategies',
      desc: 'Configure consent timeouts, max session lengths, ticket regex gates, SYSTEM fallback, remote UAC control, managed terminal privileges, and file transfer caps per group.',
    },
    {
      src: 'assets/screenshots/audit.png',
      url: 'console.internal.lan — Audit Log',
      title: 'Tamper-Evident Audit Log',
      desc: 'Searchable, filterable SQLite WAL audit ledger with one-click SHA-256 hash-chain verification, expandable JSON metadata, CSV export, and async SIEM forwarding.',
    },
  ];

  const SNIPPETS = {
    podman: `podman build -f Containerfile -t tier2-console:latest .

podman run -d --name tier2-console \\
  -p 443:443/tcp -p 3478:3478/udp \\
  -v /srv/tier2/certs:/etc/tier2-support/certs:ro,Z \\
  -v /srv/tier2/data:/var/lib/tier2-support:Z \\
  -v /srv/tier2/backups:/var/backups/tier2-support:Z \\
  --env-file /srv/tier2/console.env \\
  tier2-console:latest --config /etc/tier2-support/console.toml`,
    source: `# Build and embed the Lit v3 frontend
npm --prefix web ci --ignore-scripts
npm --prefix web run typecheck && npm --prefix web run build
node -e "const fs=require('fs'); fs.rmSync('internal/console/web/dist',{recursive:true,force:true}); fs.cpSync('web/dist','internal/console/web/dist',{recursive:true});"

# Build static Console (Linux) & Agent (Windows)
CGO_ENABLED=0 go build -mod=readonly -trimpath -o dist/tier2-console ./cmd/tier2-console
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -mod=readonly -trimpath -o dist/tier2-agent.exe ./cmd/tier2-agent`,
    windows: `# Run as Administrator on each target Windows endpoint
.\\scripts\\deploy-endpoint.ps1 \`
  -ConsoleBaseUrl "https://tier2.internal.lan" \`
  -ConsoleUdpRelay "tier2.internal.lan:3478" \`
  -EnrollmentToken "<single-use-token>" \`
  -ExpectedSignerThumbprint "<authenticode-sha1-thumbprint>"`,
  };

  let activeIndex = 0;

  // Mobile menu
  const menuBtn = document.querySelector('.menu-button');
  const mainNav = document.getElementById('main-nav');
  if (menuBtn && mainNav) {
    menuBtn.addEventListener('click', () => {
      const open = mainNav.classList.toggle('open');
      menuBtn.setAttribute('aria-expanded', String(open));
      menuBtn.setAttribute('aria-label', open ? 'Close navigation' : 'Open navigation');
    });
    mainNav.querySelectorAll('a').forEach((link) => {
      link.addEventListener('click', () => {
        mainNav.classList.remove('open');
        menuBtn.setAttribute('aria-expanded', 'false');
        menuBtn.setAttribute('aria-label', 'Open navigation');
      });
    });
  }

  // Screenshot showcase switcher
  const stageImg = document.getElementById('stage-image');
  const stageUrl = document.getElementById('stage-url');
  const stageTitle = document.getElementById('stage-title');
  const stageDesc = document.getElementById('stage-desc');
  const stageBtn = document.getElementById('stage-zoom-btn');
  const stagePanel = document.getElementById('shot-panel');
  const shotTabs = document.querySelectorAll('.shot-tabs [role="tab"]');
  const thumbCards = document.querySelectorAll('.thumb-card');

  const selectShot = (idx) => {
    activeIndex = (idx + SHOTS.length) % SHOTS.length;
    const shot = SHOTS[activeIndex];
    if (stageImg) {
      stageImg.src = shot.src;
      stageImg.alt = `${shot.title} — ${shot.desc}`;
    }
    if (stageUrl) {
      stageUrl.lastChild.textContent = shot.url;
    }
    if (stageTitle) stageTitle.textContent = shot.title;
    if (stageDesc) stageDesc.textContent = shot.desc;
    if (stageBtn) stageBtn.dataset.lightboxIndex = String(activeIndex);
    shotTabs.forEach((tab, i) => {
      const selected = i === activeIndex;
      tab.setAttribute('aria-selected', String(selected));
      if (selected && stagePanel) stagePanel.setAttribute('aria-labelledby', tab.id);
    });
    thumbCards.forEach((card, i) => {
      card.classList.toggle('active', i === activeIndex);
    });
  };

  shotTabs.forEach((tab) => {
    tab.addEventListener('click', () => selectShot(Number(tab.dataset.shotIndex)));
  });

  // Lightbox modal dialog
  const lightbox = document.getElementById('screenshot-lightbox');
  const lbImg = document.getElementById('lightbox-image');
  const lbTitle = document.getElementById('lightbox-title');
  const lbCaption = document.getElementById('lightbox-caption');
  const lbCounter = document.getElementById('lightbox-counter');
  const lbPrev = document.getElementById('lightbox-prev');
  const lbNext = document.getElementById('lightbox-next');

  const updateLightbox = (idx) => {
    activeIndex = (idx + SHOTS.length) % SHOTS.length;
    const shot = SHOTS[activeIndex];
    if (lbImg) {
      lbImg.src = shot.src;
      lbImg.alt = `${shot.title} — ${shot.desc}`;
    }
    if (lbTitle) lbTitle.textContent = shot.title;
    if (lbCaption) lbCaption.textContent = shot.desc;
    if (lbCounter) lbCounter.textContent = `${activeIndex + 1} / ${SHOTS.length}`;
    selectShot(activeIndex);
  };

  const openLightbox = (idx) => {
    if (!lightbox) return;
    updateLightbox(idx);
    if (!lightbox.open) lightbox.showModal();
  };

  document.querySelectorAll('[data-lightbox-index]').forEach((el) => {
    el.addEventListener('click', () => openLightbox(Number(el.dataset.lightboxIndex)));
  });

  thumbCards.forEach((card) => {
    card.addEventListener('click', () => openLightbox(Number(card.dataset.shotIndex)));
  });

  lbPrev?.addEventListener('click', () => updateLightbox(activeIndex - 1));
  lbNext?.addEventListener('click', () => updateLightbox(activeIndex + 1));

  lightbox?.addEventListener('keydown', (event) => {
    if (event.key === 'ArrowLeft') {
      event.preventDefault();
      updateLightbox(activeIndex - 1);
    } else if (event.key === 'ArrowRight') {
      event.preventDefault();
      updateLightbox(activeIndex + 1);
    }
  });

  // Fallback for browsers without <dialog closedby="any"> support (e.g. Safari)
  if (lightbox && !('closedBy' in HTMLDialogElement.prototype)) {
    lightbox.addEventListener('click', (event) => {
      if (event.target !== lightbox) return;
      const rect = lightbox.getBoundingClientRect();
      const inside =
        rect.top <= event.clientY &&
        event.clientY <= rect.top + rect.height &&
        rect.left <= event.clientX &&
        event.clientX <= rect.left + rect.width;
      if (!inside) lightbox.close();
    });
  }

  // Deploy snippet tabs & copy
  const snippetTabs = document.querySelectorAll('.terminal-tabs [role="tab"]');
  const snippetCode = document.getElementById('snippet-code');
  const copyBtn = document.getElementById('copy-snippet');

  snippetTabs.forEach((tab) => {
    tab.addEventListener('click', () => {
      const key = tab.dataset.snippet;
      if (!key || !SNIPPETS[key]) return;
      snippetTabs.forEach((t) => t.setAttribute('aria-selected', String(t === tab)));
      if (snippetCode) snippetCode.textContent = SNIPPETS[key];
    });
  });

  copyBtn?.addEventListener('click', async () => {
    const label = copyBtn.querySelector('span');
    try {
      await navigator.clipboard.writeText(snippetCode?.textContent || '');
      if (label) label.textContent = 'Copied';
      window.setTimeout(() => {
        if (label) label.textContent = 'Copy';
      }, 1800);
    } catch {
      if (label) label.textContent = 'Select & copy';
    }
  });
})();
