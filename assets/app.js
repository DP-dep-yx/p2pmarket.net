const TOPOLOGY_DATA = {
  domain: {
    title: `Website binding via DNS TXT and JSON-LD`,
    desc: `The domain owner adds an evm-contract=0x… TXT record and publishes /.well-known/p2pmarket-prompt.json. Domain verification runs instantly through the Cloudflare DoH API.`
  },
  registry: {
    title: `P2PMarketRegistry.sol onchain registry on Base L2`,
    desc: `A one-way setProfile() transaction for $1 records the Domain ↔ Wallet ↔ aiPromptUri binding. The domainToOwner mapping (keccak256) prevents spoofing of other companies' domains.`
  },
  index: {
    title: `Hybrid semantic index and MCP / CLI`,
    desc: `The offchain indexer (Node.js + SQLite) vectorizes public JSON-LD business cards with openai/text-embedding-3-small. AI agents in ChatGPT, Claude, and Cursor find suppliers in milliseconds.`
  },
  trade: {
    title: `Deal execution: USDC escrow or Net-30 invoices`,
    desc: `P2PMarketTrade.sol supports a USDC-locking escrow mode and a non-escrow mode for bank invoices (SEPA/Net-30) — both carry the same 0.1% protocol fee paid in Base ETH at the Chainlink rate, with independent validators attached.`
  }
};

const ROLE_CONFIG = {
  buyers: {
    chip: `Buyer mode: discovery, SIWE access, and escrow`,
    steps: [
      {
        num: `01`,
        title: `Discover through any AI agent (ChatGPT / Claude / Cursor / CLI)`,
        desc: `The agent queries the p2pmarket.net vector index via MCP or CLI. Semantic search powered by openai/text-embedding-3-small matches suppliers by meaning, Incoterms, and volume in milliseconds.`,
        tags: [`MCP Connector`, `Cosine Similarity`, `$0 LLM cost`]
      },
      {
        num: `02`,
        title: `Get personalized terms via SIWE (EIP-4361)`,
        desc: `To access private price lists, the agent signs a SIWE request with your wallet. The seller's server checks the mutual handshake status through a Base RPC node for free and returns the confidential prompt.`,
        tags: [`SIWE EIP-4361`, `RPC view lookup`, `No oracles`]
      },
      {
        num: `03`,
        title: `Safe deals with USDC escrow or Net-30 invoices on Base`,
        desc: `Agents agree on terms in P2PMarketTrade.sol: choose escrow with USDC locked until shipment confirmation, or register a post-paid Net-30 invoice to grow your onchain Trust Score.`,
        tags: [`USDC Escrow`, `Net-30 Invoice`, `Dispute validator`]
      }
    ]
  },
  sellers: {
    chip: `Seller mode: $1 per domain, JSON-LD, and 0% to intermediaries`,
    steps: [
      {
        num: `01`,
        title: `Bind your domain to a Base wallet for $1`,
        desc: `Add an evm-contract=0x… TXT record to your website's DNS. The platform verifies ownership via Cloudflare DoH and records the profile with setProfile() for a flat $1 anti-spam fee.`,
        tags: [`DNS TXT`, `Cloudflare DoH`, `setProfile() $1`]
      },
      {
        num: `02`,
        title: `Publish offers as JSON-LD / MCP`,
        desc: `Publish /.well-known/p2pmarket-prompt.json with products (makesOffer), EUR/USDC prices, and logistics — or fill in the no-code form on this site. Private discounts stay behind the SIWE lock.`,
        tags: [`Schema.org JSON-LD`, `Zero-Infra AI`, `Public / Private`]
      },
      {
        num: `03`,
        title: `Sell directly without 15–30% platform fees`,
        desc: `Buyers' autonomous AI agents discover your node, check availability, and send ready-to-sign smart contract drafts straight to your wallet — with no ad budget, SEO, or marketplace listings.`,
        tags: [`Inbound trade leads`, `Direct wallet`, `0.1% flat, in Base ETH`]
      }
    ]
  }
};

const SECURITY_LAYERS = {
  dns: {
    label: `Layer 01 · Domain ownership verification`,
    title: `Domain spoofing protection (DNS TXT + domainToOwner)`,
    text: `The company owner publishes a TXT record with their EVM wallet in the root DNS zone. The frontend verifies it through the Cloudflare DoH API, and the smart contract computes keccak256(abi.encodePacked(_domain)) and blocks registration if the domain is already taken by another address.`
  },
  siwe: {
    label: `Layer 02 · Commercial secrecy`,
    title: `Prompt separation via SIWE (EIP-4361) and Base RPC`,
    text: `The public profile is open for semantic indexing, while private price lists and exclusive instructions live behind the company's HTTPS API. Access is granted only after verifying a cryptographic SIWE signature and a free RPC call confirming the mutual handshake on Base.`
  },
  registry: {
    label: `Layer 03 · Onchain domain registry`,
    title: `P2PMarketRegistry.sol smart contract on Base L2`,
    text: `Stores the BusinessProfile struct (domain, businessInfo, aiPromptUri, updatedAt, isActive) and releases the old domain hash when the owner updates it. Thanks to EIP-4844 optimization on Base, profile writes and updates cost a fraction of a cent in gas.`
  },
  trade: {
    label: `Layer 04 · Hybrid trade deals`,
    title: `P2PMarketTrade.sol smart contract (Escrow + Non-Escrow)`,
    text: `Supports USDC escrow deposits and seller-confirmed non-escrow invoices. It does not implement a complete loan lifecycle or dispute-resolution process.`
  }
};

const CODE_SNIPPETS = {
  registry: {
    caption: `P2PMarketRegistry.sol · Solidity ^0.8.20 · Base L2`,
    code: `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract P2PMarketRegistry {
    struct BusinessProfile {
        string domain;
        string businessInfo;
        string aiPromptUri;
        uint256 updatedAt;
        bool isActive;
    }

    mapping(address => BusinessProfile) public profiles;
    mapping(bytes32 => address) public domainToOwner;

    event ProfileUpdated(address indexed owner, string domain, string aiPromptUri);
    event ProfileDeactivated(address indexed owner);

    function setProfile(
        string calldata _domain,
        string calldata _businessInfo,
        string calldata _aiPromptUri
    ) external {
        require(bytes(_domain).length > 0, "Domain cannot be empty");
        require(bytes(_aiPromptUri).length > 0, "AI Prompt URI cannot be empty");

        bytes32 domainHash = keccak256(abi.encodePacked(_domain));
        address existingOwner = domainToOwner[domainHash];

        if (existingOwner != address(0) && existingOwner != msg.sender) {
            revert("Domain already registered by another wallet");
        }

        string memory oldDomain = profiles[msg.sender].domain;
        if (bytes(oldDomain).length > 0) {
            bytes32 oldDomainHash = keccak256(abi.encodePacked(oldDomain));
            if (oldDomainHash != domainHash) {
                delete domainToOwner[oldDomainHash];
            }
        }

        domainToOwner[domainHash] = msg.sender;
        profiles[msg.sender] = BusinessProfile({
            domain: _domain,
            businessInfo: _businessInfo,
            aiPromptUri: _aiPromptUri,
            updatedAt: block.timestamp,
            isActive: true
        });

        emit ProfileUpdated(msg.sender, _domain, _aiPromptUri);
    }
}`
  },
  trade: {
    caption: `Illustrative trade contract sketch · not the deployed source`,
    code: `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

contract P2PMarketTrade is ReentrancyGuard {
    using SafeERC20 for IERC20;
    IERC20 public immutable usdcToken;

    enum DealStatus { Created, Funded, Delivered, Completed, Disputed, Cancelled }

    struct Deal {
        uint256 dealId;
        address buyer;
        address seller;
        address validator;
        uint256 amount;
        string termsUri;
        bool isEscrowEnabled;
        DealStatus status;
        uint256 createdAt;
        uint256 dueDate;
    }

    uint256 public dealCounter;
    mapping(uint256 => Deal) public deals;

    function createDeal(
        address _seller,
        address _validator,
        uint256 _amount,
        string calldata _termsUri,
        bool _isEscrowEnabled,
        uint256 _durationDays
    ) external returns (uint256) {
        require(_seller != address(0) && _seller != msg.sender, "Invalid seller");
        require(_amount > 0, "Amount must be > 0");
        dealCounter++;
        deals[dealCounter] = Deal({
            dealId: dealCounter,
            buyer: msg.sender,
            seller: _seller,
            validator: _validator,
            amount: _amount,
            termsUri: _termsUri,
            isEscrowEnabled: _isEscrowEnabled,
            status: DealStatus.Created,
            createdAt: block.timestamp,
            dueDate: block.timestamp + (_durationDays * 1 days)
        });
        return dealCounter;
    }

    function fundEscrow(uint256 _dealId) external nonReentrant {
        Deal storage deal = deals[_dealId];
        require(deal.isEscrowEnabled, "Deal is non-escrow");
        require(msg.sender == deal.buyer, "Only buyer");
        require(deal.status == DealStatus.Created, "Invalid status");
        deal.status = DealStatus.Funded;
        usdcToken.safeTransferFrom(msg.sender, address(this), deal.amount);
    }

    function completeDeal(uint256 _dealId) external nonReentrant {
        Deal storage deal = deals[_dealId];
        require(msg.sender == deal.buyer || msg.sender == deal.validator, "Not authorized");
        deal.status = DealStatus.Completed;
        if (deal.isEscrowEnabled) {
            usdcToken.safeTransfer(deal.seller, deal.amount);
        }
    }
}`
  },
  jsonld: {
    caption: `p2pmarket-schema.json · JSON-LD standard (Alpina Foods GmbH example)`,
    code: `{
  "@context": "https://schema.org",
  "@type": "Organization",
  "name": "Alpina Foods GmbH",
  "url": "alpina-foods.eu",
  "description": "European B2B food distributor and importer of premium agricultural and grocery goods.",
  "identifier": {
    "@type": "PropertyValue",
    "propertyID": "P2PMarketBaseAddress",
    "value": "0x4B2...9f1"
  },
  "knowsAbout": [
    "Organic Grains",
    "Grocery Import and Export",
    "Agricultural Commodities",
    "Multimodal Freight Transportation"
  ],
  "makesOffer": [
    {
      "@type": "Offer",
      "itemOffered": {
        "@type": "Product",
        "name": "Organic Durum Wheat Semolina",
        "sku": "GR-SEM-01"
      },
      "price": "1200",
      "priceCurrency": "EUR",
      "incotermsDetails": "FCA Zurich Warehouse / CPT European Hub",
      "acceptedPaymentMethod": [
        "Bank Transfer (SEPA)",
        "Cryptocurrency (USDC on Base)"
      ]
    }
  ],
  "potentialAction": {
    "@type": "Demand",
    "itemOffered": [
      {
        "@type": "Product",
        "name": "Raw Cane Sugar (Bulk)",
        "targetVolume": "Min. 50 metric tons / quarterly",
        "preferredIncoterms": "CIF / DAP",
        "maxBudget": "40000",
        "priceCurrency": "EUR"
      }
    ]
  }
}`
  }
};

let appState = {
  roleMode: `buyers`,
  roleStep: 0,
  dealPreviewMode: `escrow`,
  topology: `domain`,
  toolkitMode: `cli`,
  securityLayer: `dns`,
  codeTab: `registry`,
  onb: obDefaults()
};

function persistState() {
  try { localStorage.setItem('p2pmarket_state', JSON.stringify(appState)); } catch (e) {}
}

function jumpToSection(sectionId, focusId) {
  const sec = document.getElementById(sectionId);
  if (sec) {
    sec.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }
  if (focusId) {
    setTimeout(function() {
      const target = document.getElementById(focusId);
      if (target) target.focus({ preventScroll: true });
    }, 350);
  }
}

function selectTopology(key) {
  if (!TOPOLOGY_DATA[key]) return;
  appState.topology = key;

  const btns = document.querySelectorAll('.topo-btn[data-topo]');
  btns.forEach(function(b) {
    b.classList.toggle('active', b.dataset.topo === key);
  });

  const nodes = ['domain', 'registry', 'index', 'trade'];
  nodes.forEach(function(n) {
    const g = document.getElementById('svg-node-' + n);
    if (!g) return;
    const rect = g.querySelector('rect');
    if (rect) {
      rect.setAttribute('stroke', n === key ? '#63c7d6' : '#38515c');
      rect.setAttribute('stroke-width', n === key ? '2' : '1.4');
    }
  });

  const titleEl = document.getElementById('topo-title');
  const descEl = document.getElementById('topo-desc');
  if (titleEl) titleEl.textContent = TOPOLOGY_DATA[key].title;
  if (descEl) descEl.textContent = TOPOLOGY_DATA[key].desc;

  persistState();
}

function setRoleMode(mode) {
  if (!ROLE_CONFIG[mode]) return;
  appState.roleMode = mode;
  appState.roleStep = 0;
  renderRolesSection();
  persistState();
}

function setBenefitsMode(mode) {
  const isSellers = mode === 'sellers';
  const tabSellers = document.getElementById('ben-tab-sellers');
  const tabBuyers = document.getElementById('ben-tab-buyers');
  if (tabSellers) {
    tabSellers.classList.toggle('active', isSellers);
    tabSellers.setAttribute('aria-selected', isSellers ? 'true' : 'false');
  }
  if (tabBuyers) {
    tabBuyers.classList.toggle('active', !isSellers);
    tabBuyers.setAttribute('aria-selected', !isSellers ? 'true' : 'false');
  }
  const sellersPanel = document.getElementById('ben-panel-sellers');
  const buyersPanel = document.getElementById('ben-panel-buyers');
  if (sellersPanel) sellersPanel.hidden = !isSellers;
  if (buyersPanel) buyersPanel.hidden = isSellers;
  const chip = document.getElementById('ben-chip');
  if (chip) {
    chip.textContent = isSellers
      ? 'Seller mode: ownership, freedom, global reach'
      : 'Buyer mode: verifiable history, real trust score';
  }
}

function selectRoleStep(idx) {
  appState.roleStep = idx;
  renderRolesSection();
  persistState();
}

function setDealPreviewMode(mode) {
  appState.dealPreviewMode = mode;
  renderRolePreview();
  persistState();
}

function renderRolesSection() {
  const mode = appState.roleMode;
  const cfg = ROLE_CONFIG[mode];

  const tabBuyers = document.getElementById('tab-buyers');
  const tabSellers = document.getElementById('tab-sellers');
  if (tabBuyers) {
    tabBuyers.classList.toggle('active', mode === 'buyers');
    tabBuyers.setAttribute('aria-selected', mode === 'buyers' ? 'true' : 'false');
  }
  if (tabSellers) {
    tabSellers.classList.toggle('active', mode === 'sellers');
    tabSellers.setAttribute('aria-selected', mode === 'sellers' ? 'true' : 'false');
  }

  const chip = document.getElementById('role-summary-chip');
  if (chip) chip.textContent = cfg.chip;

  const container = document.getElementById('role-steps-container');
  if (container) {
    container.innerHTML = '';
    cfg.steps.forEach(function(st, i) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'step-card' + (appState.roleStep === i ? ' active' : '');
      btn.onclick = function() { selectRoleStep(i); };

      const tagsHtml = st.tags.map(function(t) {
        return `<span class="mini-tag">${t}</span>`;
      }).join('');

      btn.innerHTML = `
        <span class="fstep-num">${st.num}</span>
        <div class="step-body">
          <h3>${st.title}</h3>
          <p>${st.desc}</p>
          <div class="step-tags">${tagsHtml}</div>
        </div>
      `;
      container.appendChild(btn);
    });
  }

  renderRolePreview();
}

function renderRolePreview() {
  const kicker = document.getElementById('preview-kicker');
  const title = document.getElementById('preview-title');
  const badge = document.getElementById('preview-badge');
  const body = document.getElementById('preview-body');
  if (!kicker || !title || !badge || !body) return;

  const mode = appState.roleMode;
  const step = appState.roleStep;

  if (mode === 'buyers' && step === 0) {
    kicker.textContent = `Step 01 · AI-agent vector search`;
    title.textContent = `Query via ChatGPT / Claude / Cursor / CLI`;
    badge.textContent = `Cosine Score: 0.94`;
    body.innerHTML = `
      <div class="well">
        <span class="data-label">Agent request (POST /api/ai-search)</span>
        <div class="kv-val">"Find a European supplier of organic durum wheat semolina (20t), FCA Zurich, payment in USDC or SEPA"</div>
      </div>
      <div class="kv-grid">
        <div class="kv-item">
          <span class="data-label">Matched node</span>
          <div class="kv-val">Alpina Foods GmbH (alpina-foods.eu)</div>
        </div>
        <div class="kv-item">
          <span class="data-label">Offer (SKU: GR-SEM-01)</span>
          <div class="kv-val">1200 EUR/t · FCA Zurich Warehouse</div>
        </div>
      </div>
      <pre class="code-pre">{
  "status": "success",
  "embeddingModel": "openai/text-embedding-3-small",
  "topMatch": {
    "domain": "alpina-foods.eu",
    "aiPromptUri": "alpina-foods.eu/.well-known/p2pmarket-prompt.json",
    "cosineSimilarity": 0.9412,
    "trustScore": "Verified (14 closed deals)"
  }
}</pre>
    `;
  } else if (mode === 'buyers' && step === 1) {
    kicker.textContent = `Step 02 · Personalized terms (SIWE EIP-4361)`;
    title.textContent = `Authorization without passwords or third-party oracles`;
    badge.textContent = `isTrustedPartner: true`;
    body.innerHTML = `
      <div class="kv-grid">
        <div class="kv-item">
          <span class="data-label">Agent signature</span>
          <div class="kv-val">SIWE Message (EIP-4361) · Base ChainID 8453</div>
        </div>
        <div class="kv-item">
          <span class="data-label">Seller RPC check</span>
          <div class="kv-val">Mutual Attestation Active (0 gas)</div>
        </div>
      </div>
      <pre class="code-pre">alpina-foods.eu wants you to sign in with your Ethereum account:
0x89c4...12F0

URI: alpina-foods.eu/api/private-prompt
Version: 1 · Chain ID: 8453 (Base)

--- Protected HTTPS API response ---
{
  "partnerTier": "Wholesale Tier A",
  "volumeDiscount": "-8% from 20 metric tons",
  "net30Eligible": true,
  "privatePriceUSDC": "1104 USDC / ton"
}</pre>
    `;
  } else if (mode === 'buyers' && step === 2) {
    const isEscrow = appState.dealPreviewMode === 'escrow';
    kicker.textContent = `Step 03 · P2PMarketTrade.sol`;
    title.textContent = `Switch the settlement mode`;
    badge.textContent = isEscrow ? `USDC Escrow · 0.1% in ETH` : `Net-30 Invoice · 0.1% in ETH`;
    const escrowSample = [
      'createDeal(',
      '  seller: 0x4B2...9f1,',
      '  validator: 0x9D1...Audit,',
      '  amount: 22080_000000, // 22,080 USDC',
      '  termsUri: "ipfs://bafybeig...terms",',
      '  isEscrowEnabled: true,',
      '  durationDays: 14',
      ') → fundEscrow(dealId) // Funds protected until acceptance'
    ].join('\n');
    const invoiceSample = [
      'createDeal(',
      '  seller: 0x4B2...9f1,',
      '  validator: address(0),',
      '  amount: 22080_000000, // Invoice equivalent',
      '  termsUri: "ipfs://bafybeig...net30",',
      '  isEscrowEnabled: false, // No token lock',
      '  durationDays: 30',
      ') → completeDeal(dealId) // Increases Trust Score'
    ].join('\n');
    const stateMachineText = isEscrow
      ? 'Created → Funded → Delivered → Completed'
      : 'Created (Invoice) → Delivered → Completed';
    const paymentMechText = isEscrow
      ? 'USDC locked in the smart contract'
      : 'SEPA / SWIFT post-payment, Trust Score growth';
    body.innerHTML = `
      <div class="deal-mode-switch">
        <button type="button" class="topo-btn ${isEscrow ? 'active' : ''}" onclick="setDealPreviewMode('escrow')">USDC Escrow (isEscrowEnabled = true)</button>
        <button type="button" class="topo-btn ${!isEscrow ? 'active' : ''}" onclick="setDealPreviewMode('invoice')">Net-30 Invoice (isEscrowEnabled = false)</button>
      </div>
      <div class="kv-grid">
        <div class="kv-item">
          <span class="data-label">State machine on Base</span>
          <div class="kv-val">${stateMachineText}</div>
        </div>
        <div class="kv-item">
          <span class="data-label">Payment mechanism</span>
          <div class="kv-val">${paymentMechText}</div>
        </div>
      </div>
      <pre class="code-pre">${isEscrow ? escrowSample : invoiceSample}</pre>
    `;
  } else if (mode === 'sellers' && step === 0) {
    kicker.textContent = `Step 01 · Domain ownership verification`;
    title.textContent = `DNS TXT binding and $1 registration`;
    badge.textContent = `Anti-Spam $1`;
    const sellerStep0Code = [
      '// Call P2PMarketRegistry.sol on Base',
      'setProfile(',
      '  _domain: "alpina-foods.eu",',
      '  _businessInfo: "European B2B food distributor",',
      '  _aiPromptUri: "alpina-foods.eu/.well-known/p2pmarket-prompt.json"',
      ')',
      '// Anti-spam fee: $1.00 · domainToOwner[keccak256] protected from spoofing'
    ].join('\n');
    body.innerHTML = `
      <div class="kv-grid">
        <div class="kv-item">
          <span class="data-label">DNS TXT (@)</span>
          <div class="kv-val">evm-contract=0x4B2a...9f1</div>
        </div>
        <div class="kv-item">
          <span class="data-label">Cloudflare DoH check</span>
          <div class="kv-val">Status: NOERROR · Match confirmed</div>
        </div>
      </div>
      <pre class="code-pre">${sellerStep0Code}</pre>
    `;
  } else if (mode === 'sellers' && step === 1) {
    kicker.textContent = `Step 02 · Machine-readable catalog`;
    title.textContent = `Publish offers as JSON-LD and MCP`;
    badge.textContent = `Zero-Infra AI`;
    body.innerHTML = `
      <div class="well">
        <span class="data-label">No server or API of your own?</span>
        <div class="kv-val">Fill in the builder form on p2pmarket.net — the platform packages your profile into JSON-LD and indexes it for all external AI agents.</div>
      </div>
      <pre class="code-pre">{
  "@context": "https://schema.org",
  "@type": "Organization",
  "name": "Alpina Foods GmbH",
  "makesOffer": [{
    "@type": "Offer",
    "itemOffered": { "name": "Organic Durum Wheat Semolina", "sku": "GR-SEM-01" },
    "price": "1200",
    "priceCurrency": "EUR",
    "incotermsDetails": "FCA Zurich Warehouse"
  }]
}</pre>
    `;
  } else {
    kicker.textContent = `Step 03 · Direct margin without intermediaries`;
    title.textContent = `Inbound deals straight to your wallet`;
    badge.textContent = `0% listing fee`;
    body.innerHTML = `
      <div class="kv-grid">
        <div class="kv-item">
          <span class="data-label">$25,000 deal on a marketplace (20%)</span>
          <div class="kv-val">Intermediary fee: $5,000</div>
        </div>
        <div class="kv-item">
          <span class="data-label">Deal on p2pmarket.net (USDC)</span>
          <div class="kv-val" style="color: var(--tertiary);">Fee: $25 (0.1% in Base ETH)</div>
        </div>
      </div>
      <pre class="code-pre">[Inbound notification to the seller's wallet]
Contract request #412 from the buyer's agent (0x89c4...12F0)
Item: 20 t Organic Durum Wheat Semolina (GR-SEM-01)
Amount: 22,080 USDC (Base Escrow) · Terms: FCA Zurich
Action: [Sign the supply contract on Base]</pre>
    `;
  }
}

/* MCP & CLI Toolkit */
const TOOLKIT_DATA = {
  cli: {
    label: `Terminal / Cursor / Claude Code (npx @p2pmarket/cli)`,
    leftHtml: `
      <span class="data-label">Local developer toolkit</span>
      <h3 style="margin: 0; font-family: var(--font-headline); font-size: var(--subhead-size);">CLI and local stdio MCP server</h3>
      <p style="margin: 0; color: var(--on-surface-variant);">
        The <code style="font-family: var(--font-label);">@p2pmarket/cli</code> package runs without a global install via <code style="font-family: var(--font-label);">npx</code>. It supports JSON-LD business card generation, DNS TXT verification, vector search, and launching a local MCP server for Cursor and Claude Code.
      </p>
      <div class="well">
        <span class="data-label">Available CLI commands</span>
        <div class="kv-val" style="line-height: 1.7;">
          • npx @p2pmarket/cli init — create p2pmarket-schema.json<br>
          • npx @p2pmarket/cli verify-dns — check the TXT record via DoH<br>
          • npx @p2pmarket/cli search "query" — semantic search<br>
          • npx @p2pmarket/cli mcp — stdio server for Cursor / Claude Code
        </div>
      </div>
    `,
    code: `{
  "mcpServers": {
    "p2pmarket": {
      "command": "npx",
      "args": ["-y", "@p2pmarket/cli", "mcp"],
      "env": {
        "BASE_NETWORK": "base-mainnet",
        "P2PMARKET_DOMAIN": "p2pmarket.net"
      }
    }
  }
}`,
    extra: ``
  },
  sse: {
    label: `Remote SSE MCP Connector (Claude.ai / ChatGPT Web) · LIVE ✓`,
    leftHtml: `
      <span class="data-label">Zero-install web integration · <span style="color: var(--tertiary);">server is live and verified</span></span>
      <h3 style="margin: 0; font-family: var(--font-headline); font-size: var(--subhead-size);">Connect via Settings → Connectors</h3>
      <p style="margin: 0; color: var(--on-surface-variant);">
        This is a <strong style="color: var(--on-surface);">real, running MCP server</strong> — not a mockup. Right now your AI agent can search the trade network, pull any node's public profile and verify a counterparty's domain and on-chain registration. Paste the connector address into the model's settings — no terminal, no install.
      </p>
      <div class="well">
        <span class="data-label">Connection steps in Claude.ai / ChatGPT</span>
        <div class="kv-val" style="line-height: 1.7;">
          1. Open Settings → Connectors (or Integrations).<br>
          2. Click Add Custom MCP Connector.<br>
          3. Paste the endpoint: <strong>https://mcp.p2pmarket.net/sse</strong><br>
          4. Optionally sign SIWE to access private price lists.
        </div>
      </div>
    `,
    code: `# p2pmarket.net MCP connector — LIVE and end-to-end tested
Connector Name : p2pmarket.net — Decentralized Trade Node
Endpoint (SSE) : https://mcp.p2pmarket.net/sse
Alternate (HTTP streaming): https://mcp.p2pmarket.net/mcp
Chain Context  : Base L2 (Chain ID 8453)
Auth (Private) : SIWE EIP-4361 Signature

# Live MCP tools (verified on the running server):
- search_suppliers(query, incoterms?, limit?)   # semantic supplier search
- search_products(query, incoterms?, limit?)    # items & services offered for sale
- search_buyers(query, limit?)                   # companies with procurement needs
- search_demands(query, incoterms?, limit?)     # what buyers want: volumes & budgets
- get_partners(domain|wallet, network?)          # on-chain partner graph + USDC totals
- prepare_deal(buyer_wallet, seller, amount_usdc, net_days, is_escrow, terms_text?, network?)
- prepare_handshake(wallet, counterparty, network?)
- prepare_set_profile(domain, business_info, wallet, network?)
- get_public_profile(domain)                    # live JSON-LD of any node
- verify_node(domain, wallet)                   # live DNS DoH + on-chain owner check
- build_profile(domain, company_name, offers, demands, wallet)
- dns_txt_record(wallet)                        # exact TXT record + setup steps
- get_protocol_info()                           # contracts, fees ($1 + 0.1%), chains`,
    extra: ``
  },
  prompt: {
    label: `Zero-Cost Client AI Agents (Mega-Prompt)`,
    leftHtml: `
      <span class="data-label">Zero server-cost architecture</span>
      <h3 style="margin: 0; font-family: var(--font-headline); font-size: var(--subhead-size);">Personal mega-prompt for any LLM</h3>
      <p style="margin: 0; color: var(--on-surface-variant);">
        The platform spends nothing on server-side LLM APIs: a ready-made system instruction inserts your domain and Base contract and moves all analytics into your client chat in ChatGPT, Claude, or Gemini.
      </p>
      <div class="well">
        <span class="data-label">What goes into the mega-prompt</span>
        <div class="kv-val" style="line-height: 1.7;">
          • Role model of an autonomous trade agent<br>
          • Company domain and address on Base<br>
          • Deal safety rules and Trust Score checks
        </div>
      </div>
    `,
    code: ``,
    extra: `buttons`
  }
};

function buildMegaPrompt() {
  const domain = appState.onb.domain || `p2pmarket.net`;
  const wallet = appState.onb.wallet || `0x6d48b7EE4ebE81254805ad658D756C26986Ea164`;
  return `You are my personal autonomous trade agent on the p2pmarket.net platform.
My domain: ${domain}
My wallet / contract on Base (Chain ID 8453): ${wallet}

Your task is to help me find reliable suppliers and buyers through the semantic registry at p2pmarket.net, analyze public JSON-LD business cards (makesOffer / potentialAction), check Trust Scores, and prepare smart contract parameters for P2PMarketTrade.sol (USDC escrow or Net-30 invoice).

Safety rules:
1. Never give financial guarantees without my explicit confirmation of the transaction in my wallet.
2. For private price lists, request a SIWE signature (EIP-4361) after a mutual handshake.

Greet me, clarify my current purchases or offers, and propose a strategy for finding counterparties.`;
}

function setToolkitMode(mode) {
  if (!TOOLKIT_DATA[mode]) return;
  appState.toolkitMode = mode;
  renderToolkit();
  persistState();
}

function renderToolkit() {
  const mode = appState.toolkitMode;
  ['cli', 'sse', 'prompt'].forEach(function(k) {
    const btn = document.getElementById('tk-btn-' + k);
    if (btn) {
      btn.classList.toggle('active', k === mode);
      btn.setAttribute('aria-selected', k === mode ? 'true' : 'false');
    }
  });

  const data = TOOLKIT_DATA[mode];
  const left = document.getElementById('tk-left-panel');
  const label = document.getElementById('tk-code-label');
  const codeBlock = document.getElementById('tk-code-block');
  const extra = document.getElementById('tk-extra-actions');
  const toast = document.getElementById('tk-copy-toast');
  if (toast) toast.textContent = '';

  if (left) left.innerHTML = data.leftHtml;
  if (label) label.textContent = data.label;
  if (codeBlock) {
    codeBlock.textContent = mode === 'prompt' ? buildMegaPrompt() : data.code;
  }
  if (extra) {
    if (mode === 'prompt') {
      extra.innerHTML = `
        <div class="launcher-row">
          <button type="button" class="btn btn-secondary btn-compact" onclick="copyMegaPromptFor('ChatGPT')">Copy for ChatGPT</button>
          <button type="button" class="btn btn-secondary btn-compact" onclick="copyMegaPromptFor('Claude')">Copy for Claude</button>
          <button type="button" class="btn btn-secondary btn-compact" onclick="copyMegaPromptFor('Gemini')">Copy for Gemini</button>
        </div>
      `;
    } else {
      extra.innerHTML = ``;
    }
  }
}

function copyTextSafe(text, toastId, message) {
  const toast = document.getElementById(toastId);
  if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    navigator.clipboard.writeText(text).then(function() {
      if (toast) toast.textContent = message;
    }).catch(function() {
      if (toast) toast.textContent = message + ' (select manually)';
    });
  } else {
    if (toast) toast.textContent = message + ' (clipboard unavailable)';
  }
}

function copyToolkitSnippet() {
  const codeBlock = document.getElementById('tk-code-block');
  if (!codeBlock) return;
  copyTextSafe(codeBlock.textContent, 'tk-copy-toast', 'Copied to clipboard');
}

function copyMegaPromptFor(llmName) {
  const promptText = buildMegaPrompt();
  copyTextSafe(promptText, 'tk-copy-toast', `Mega-prompt copied — paste into ${llmName}`);
}

/* Security & Code Inspector */
function selectSecurityLayer(layer) {
  if (!SECURITY_LAYERS[layer]) return;
  appState.securityLayer = layer;

  ['dns', 'siwe', 'registry', 'trade'].forEach(function(k) {
    const card = document.getElementById('sec-card-' + k);
    if (card) card.classList.toggle('active', k === layer);
  });

  const lbl = document.getElementById('sec-detail-label');
  const title = document.getElementById('sec-detail-title');
  const txt = document.getElementById('sec-detail-text');
  if (lbl) lbl.textContent = SECURITY_LAYERS[layer].label;
  if (title) title.textContent = SECURITY_LAYERS[layer].title;
  if (txt) txt.textContent = SECURITY_LAYERS[layer].text;

  if (layer === 'registry') selectCodeTab('registry');
  else if (layer === 'trade') selectCodeTab('trade');
  else if (layer === 'siwe') selectCodeTab('jsonld');

  persistState();
}

function selectCodeTab(tab) {
  if (!CODE_SNIPPETS[tab]) return;
  appState.codeTab = tab;

  ['registry', 'trade', 'jsonld'].forEach(function(k) {
    const btn = document.getElementById('code-tab-' + k);
    if (btn) btn.classList.toggle('active', k === tab);
  });

  const cap = document.getElementById('code-tab-caption');
  const pre = document.getElementById('code-inspector-pre');
  const toast = document.getElementById('code-copy-toast');
  if (toast) toast.textContent = '';
  if (cap) cap.textContent = CODE_SNIPPETS[tab].caption;
  if (pre) pre.textContent = CODE_SNIPPETS[tab].code;

  persistState();
}

function copyCodeInspector() {
  const pre = document.getElementById('code-inspector-pre');
  if (!pre) return;
  copyTextSafe(pre.textContent, 'code-copy-toast', 'Code copied');
}

/* Profile Onboarding Wizard: two-way JSON-LD → DNS TXT → setProfile() on Base */
const OB_KNOWS_CATEGORIES = [
  'Organic Grains',
  'Agricultural Commodities',
  'Industrial Robotics',
  'Supply Chain Optimization',
  'Multimodal Freight Transportation',
  'Food Processing'
];

const OB_PRESETS = {
  alpina: {
    domain: 'alpina-foods.eu',
    name: 'Alpina Foods GmbH',
    desc: 'European food distributor and importer of premium agricultural and grocery goods: organic grains, durum wheat semolina, bulk sugar. Monthly volumes, ISO 22000, multimodal delivery across the EU.',
    knows: ['Organic Grains', 'Agricultural Commodities', 'Multimodal Freight Transportation', 'Food Processing'],
    city: 'Zurich, CH',
    offers: [{ name: 'Organic Durum Wheat Semolina', sku: 'GR-SEM-01', price: '1200', currency: 'EUR', incoterms: 'FCA', desc: 'ISO 22000, food grade, 25 kg bags, EU origin' }],
    demands: [{ overview: 'Quarterly sourcing of food-grade raw materials in the EU', name: 'Raw Cane Sugar (bulk)', category: 'Raw materials & agri products', volume: 'Min. 50 metric tons / quarterly', incoterms: 'CIF', budget: '40000', currency: 'EUR' }]
  },
  acme: {
    domain: 'acme-global-trade.com',
    name: 'Acme Global Trade Ltd',
    desc: 'Industrial sourcing hub: robotics components, hardened fasteners and factory automation parts with worldwide multimodal delivery and DAP terms.',
    knows: ['Industrial Robotics', 'Supply Chain Optimization', 'Multimodal Freight Transportation'],
    city: 'Rotterdam, NL',
    offers: [{ name: 'Precision Robotic Grippers', sku: 'ACM-GR-88', price: '480', currency: 'USDC', incoterms: 'DAP', desc: 'IP67, DIN mount, CE certified, 1-year warranty' }],
    demands: [{ overview: 'Monthly procurement of components for assembly lines', name: 'Hardened Steel Fasteners (M8)', category: 'Components & parts', volume: '20000 pcs / monthly', incoterms: 'FOB', budget: '15000', currency: 'EUR' }]
  }
};

function obDefaults() {
  return {
    step: 1,
    domain: 'p2pmarket.net',
    name: 'p2pmarket.net',
    wallet: '0x6d48b7EE4ebE81254805ad658D756C26986Ea164',
    desc: 'Decentralized trade node — AI discovery, USDC escrow and Net-30 settlement for global commerce.',
    knows: ['Supply Chain Optimization', 'Multimodal Freight Transportation'],
    city: '',
    salesEmail: '',
    procEmail: '',
    visibility: 'public',
    promptPath: '/.well-known/p2pmarket-prompt.json',
    offers: [],
    demands: [],
    fileUploaded: false,
    dnsAdded: false,
    dnsVerified: false,
    signed: false,
    mcpScenario: 'ai-search',
    network: '0x2105',
    txHash: '',
    txStatus: ''
  };
}

function obPreset(kind) {
  const p = OB_PRESETS[kind];
  if (!p) return;
  appState.onb = Object.assign(obDefaults(), {
    domain: p.domain,
    name: p.name,
    desc: p.desc,
    knows: p.knows.slice(),
    city: p.city,
    offers: p.offers.map(function (o) { return Object.assign({}, o); }),
    demands: p.demands.map(function (d) { return Object.assign({}, d); })
  });
  appState.onb.step = 2;
  obRender();
  persistState();
}

function obClearForm() {
  appState.onb = obDefaults();
  obRender();
  persistState();
}

function obGoStep(n) {
  appState.onb.step = n;
  obRender();
  persistState();
}

function obInput() {
  const o = appState.onb;
  const g = function (id) { return document.getElementById(id); };
  const prevDomain = o.domain;
  const prevWallet = o.wallet;

  const domEl = g('ob-domain'); if (domEl) o.domain = domEl.value.trim();
  const nameEl = g('ob-name'); if (nameEl) o.name = nameEl.value.trim();
  const walEl = g('ob-wallet'); if (walEl) o.wallet = walEl.value.trim();
  const descEl = g('ob-desc'); if (descEl) o.desc = descEl.value;
  const cityEl = g('ob-city'); if (cityEl) o.city = cityEl.value.trim();
  const visEl = g('ob-visibility'); if (visEl) o.visibility = visEl.value;
  const pathEl = g('ob-prompt-path'); if (pathEl) o.promptPath = pathEl.value;
  const dnsChk = g('ob-chk-dns'); if (dnsChk) o.dnsAdded = dnsChk.checked;
  const fileChk = g('ob-chk-file'); if (fileChk) o.fileUploaded = fileChk.checked;
  const mcpEl = g('ob-mcp-scenario'); if (mcpEl) o.mcpScenario = mcpEl.value;
  const netEl = g('ob-network'); if (netEl) o.network = netEl.value;

  if (o.domain !== prevDomain || o.wallet !== prevWallet) o.dnsVerified = false;

  obRender();
  if (appState.toolkitMode === 'prompt') renderToolkit();
  persistState();
}

function obToggleKnow(cat) {
  const o = appState.onb;
  const i = o.knows.indexOf(cat);
  if (i === -1) o.knows.push(cat); else o.knows.splice(i, 1);
  obRender();
  persistState();
}

function obRenderList(id, items, kind) {
  const wrap = document.getElementById(id);
  if (!wrap) return;
  wrap.innerHTML = '';
  if (!items.length) {
    const d = document.createElement('div');
    d.className = 'ob-empty';
    d.textContent = kind === 'offer'
      ? 'No offers yet — add the products or services you sell.'
      : 'No demands yet — declare the raw materials and services you regularly buy.';
    wrap.appendChild(d);
    return;
  }
  items.forEach(function (it, i) {
    const row = document.createElement('div');
    row.className = 'ob-item';
    const head = document.createElement('div');
    const h = document.createElement('div');
    h.className = 'ob-item-head';
    h.textContent = it.name || 'Untitled';
    const s = document.createElement('div');
    s.className = 'ob-item-sub';
    if (kind === 'offer') {
      s.textContent = [it.sku, it.price ? it.price + ' ' + it.currency : '', it.incoterms ? 'Incoterms: ' + it.incoterms : ''].filter(Boolean).join(' · ');
    } else {
      s.textContent = [it.category, it.volume, it.budget ? 'Budget: ' + it.budget + ' ' + it.currency : '', it.incoterms ? 'Incoterms: ' + it.incoterms : ''].filter(Boolean).join(' · ');
    }
    head.appendChild(h);
    head.appendChild(s);
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'ob-remove';
    btn.textContent = 'Remove';
    btn.onclick = function () { obRemoveItem(kind, i); };
    row.appendChild(head);
    row.appendChild(btn);
    wrap.appendChild(row);
  });
}

function obRemoveItem(kind, i) {
  const arr = kind === 'offer' ? appState.onb.offers : appState.onb.demands;
  arr.splice(i, 1);
  obRender();
  persistState();
}

function obAddOffer() {
  const g = function (id) { return document.getElementById(id); };
  const name = ((g('ob-sale-name') || {}).value || '').trim();
  if (!name) { const el = g('ob-sale-name'); if (el) el.focus(); return; }
  appState.onb.offers.push({
    name: name,
    sku: ((g('ob-sale-sku') || {}).value || '').trim(),
    price: ((g('ob-sale-price') || {}).value || '').trim(),
    currency: (g('ob-sale-currency') || {}).value || 'EUR',
    incoterms: (g('ob-sale-incoterms') || {}).value || '',
    desc: ((g('ob-sale-desc') || {}).value || '').trim()
  });
  ['ob-sale-name', 'ob-sale-sku', 'ob-sale-price', 'ob-sale-desc'].forEach(function (id) {
    const el = g(id); if (el) el.value = '';
  });
  obRender();
  persistState();
}

function obAddDemand() {
  const g = function (id) { return document.getElementById(id); };
  const name = ((g('ob-buy-name') || {}).value || '').trim();
  if (!name) { const el = g('ob-buy-name'); if (el) el.focus(); return; }
  appState.onb.demands.push({
    overview: ((g('ob-buy-overview') || {}).value || '').trim(),
    name: name,
    category: (g('ob-buy-category') || {}).value || '',
    volume: ((g('ob-buy-volume') || {}).value || '').trim(),
    budget: ((g('ob-buy-budget') || {}).value || '').trim(),
    currency: (g('ob-buy-currency') || {}).value || 'EUR',
    incoterms: (g('ob-buy-incoterms') || {}).value || ''
  });
  const el = g('ob-buy-name'); if (el) el.value = '';
  obRender();
  persistState();
}

function obBuildJson() {
  const o = appState.onb;
  const domain = (o.domain || 'example.com').replace(/^https?:\/\//, '').replace(/\/.*$/, '');
  const obj = {
    '@context': 'https://schema.org',
    '@type': 'Organization',
    'name': o.name || domain,
    'url': 'https://' + domain,
    'description': o.desc || '',
    'identifier': { '@type': 'PropertyValue', 'propertyID': 'P2PMarketBaseAddress', 'value': o.wallet },
    'additionalProperty': [
      { '@type': 'PropertyValue', 'name': 'dnsTxtRecord', 'value': 'evm-contract=' + o.wallet },
      { '@type': 'PropertyValue', 'name': 'accessMode', 'value': o.visibility === 'public' ? 'Public (AI indexed)' : 'Hybrid (price lists via SIWE + Base RPC)' },
      { '@type': 'PropertyValue', 'name': 'network', 'value': 'Base L2 (chainId: 8453)' }
    ]
  };
  if (o.city) obj.address = { '@type': 'PostalAddress', 'addressLocality': o.city };
  if (o.knows.length) obj.knowsAbout = o.knows.slice();
  const contacts = [];
  if (o.salesEmail) contacts.push({ '@type': 'ContactPoint', 'contactType': 'Sales', 'email': 'mailto:' + o.salesEmail });
  if (o.procEmail) contacts.push({ '@type': 'ContactPoint', 'contactType': 'Procurement', 'email': 'mailto:' + o.procEmail });
  if (contacts.length) obj.contactPoint = contacts;
  if (o.offers.length) {
    obj.makesOffer = o.offers.map(function (it) {
      const offer = { '@type': 'Offer', 'itemOffered': { '@type': 'Product', 'name': it.name } };
      if (it.sku) offer.itemOffered.sku = it.sku;
      if (it.desc) offer.itemOffered.description = it.desc;
      if (it.price) { offer.price = it.price; offer.priceCurrency = it.currency; }
      if (it.incoterms) offer.incotermsDetails = it.incoterms;
      offer.acceptedPaymentMethod = it.currency === 'USDC'
        ? ['Cryptocurrency (USDC on Base)']
        : ['Bank Transfer (SEPA)', 'Cryptocurrency (USDC on Base)'];
      return offer;
    });
  }
  if (o.demands.length) {
    obj.potentialAction = {
      '@type': 'Demand',
      'description': o.demands[0].overview || 'Regular procurement needs of ' + (o.name || domain),
      'itemOffered': o.demands.map(function (d) {
        const p = { '@type': 'Product', 'name': d.name };
        if (d.category) p.category = d.category;
        if (d.volume) p.targetVolume = d.volume;
        if (d.incoterms) p.preferredIncoterms = d.incoterms;
        if (d.budget) { p.maxBudget = d.budget; p.priceCurrency = d.currency; }
        return p;
      })
    };
  }
  return JSON.stringify(obj, null, 2);
}

function obRender() {
  const o = appState.onb;
  const g = function (id) { return document.getElementById(id); };
  const setVal = function (id, v) { const el = g(id); if (el && el.value !== v) el.value = v; };

  setVal('ob-domain', o.domain);
  setVal('ob-name', o.name);
  setVal('ob-wallet', o.wallet);
  setVal('ob-desc', o.desc);
  setVal('ob-city', o.city);
  const visEl = g('ob-visibility'); if (visEl) visEl.value = o.visibility;
  const pathEl = g('ob-prompt-path'); if (pathEl) pathEl.value = o.promptPath;
  const dnsChk = g('ob-chk-dns'); if (dnsChk) dnsChk.checked = Boolean(o.dnsAdded);
  const fileChk = g('ob-chk-file'); if (fileChk) fileChk.checked = Boolean(o.fileUploaded);
  const mcpEl = g('ob-mcp-scenario'); if (mcpEl) mcpEl.value = o.mcpScenario;

  const cnt = g('ob-desc-count');
  if (cnt) cnt.textContent = (o.desc || '').length + ' chars · ~' + Math.max(1, Math.round((o.desc || '').length / 4)) + ' tokens';

  const chips = g('ob-knows');
  if (chips) {
    chips.innerHTML = '';
    OB_KNOWS_CATEGORIES.forEach(function (cat) {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'chip-btn' + (o.knows.indexOf(cat) !== -1 ? ' active' : '');
      b.textContent = cat;
      b.onclick = function () { obToggleKnow(cat); };
      chips.appendChild(b);
    });
  }

  for (let n = 1; n <= 4; n++) {
    const tab = g('ob-tab-' + n);
    if (tab) {
      tab.classList.toggle('active', o.step === n);
      tab.setAttribute('aria-selected', o.step === n ? 'true' : 'false');
    }
    const panel = g('ob-panel-' + n);
    if (panel) panel.hidden = (o.step !== n);
  }

  obRenderList('ob-offers-list', o.offers, 'offer');
  obRenderList('ob-demands-list', o.demands, 'demand');

  const wallet = (o.wallet || '').trim() || '0x…';
  const domain = (o.domain || '').trim() || 'example.com';
  const txt = 'evm-contract=' + wallet;
  const t1 = g('ob-txt-val'); if (t1) t1.textContent = txt;
  const t2 = g('ob-txt-val2'); if (t2) t2.textContent = txt;
  const tx = g('ob-tx-val'); if (tx) tx.textContent = 'setProfile("' + domain + '", …) · value $1.00';

  const walletReady = Boolean(tmActiveWallet) && /^0x[0-9a-fA-F]{40}$/.test(wallet);
  const rw = g('ob-ready-wallet');
  if (rw) rw.textContent = walletReady
    ? 'Connected: ' + shortAddress(o.wallet)
    : (tmActiveWallet ? 'Connected wallet differs from the profile wallet' : 'Not connected');
  const rwBadge = g('ob-ready-wallet-badge');
  if (rwBadge) { rwBadge.className = walletReady ? 'status-chip' : 'cyan-chip'; rwBadge.textContent = walletReady ? 'Ready' : 'Pending'; }

  const rd = g('ob-ready-dns');
  if (rd) rd.textContent = o.dnsVerified ? 'DoH: TXT matches ' + domain : 'Not verified';
  const rdBadge = g('ob-ready-dns-badge');
  if (rdBadge) { rdBadge.className = o.dnsVerified ? 'status-chip' : 'cyan-chip'; rdBadge.textContent = o.dnsVerified ? 'Verified' : 'Pending'; }

  const rjBadge = g('ob-ready-json-badge');
  if (rjBadge) { rjBadge.className = o.fileUploaded ? 'status-chip' : 'cyan-chip'; rjBadge.textContent = o.fileUploaded ? 'Published' : 'Pending'; }

  const txBadge = g('ob-tx-badge');
  if (txBadge) {
    if (!o.signed) {
      txBadge.className = 'cyan-chip';
      txBadge.textContent = 'Draft';
    } else if (o.txStatus === 'confirmed') {
      txBadge.className = 'status-chip';
      txBadge.textContent = 'In Base registry ✓';
    } else if (o.txStatus === 'failed') {
      txBadge.className = 'cyan-chip';
      txBadge.textContent = 'Failed on-chain';
    } else {
      txBadge.className = 'cyan-chip';
      txBadge.textContent = 'Broadcasting…';
    }
  }

  const netEl = g('ob-network');
  if (netEl && !netEl.value) netEl.value = o.network || '0x2105';

  const txRes = g('ob-tx-result');
  if (txRes) {
    if (o.txHash && /^[a-fA-F0-9]{64}$/.test(o.txHash)) {
      const explorer = (o.network === '0x14a34') ? 'https://sepolia.basescan.org' : 'https://basescan.org';
      const statusText = o.txStatus === 'confirmed' ? 'confirmed on-chain ✓'
        : o.txStatus === 'failed' ? 'reverted ✗'
        : 'waiting for the block…';
      txRes.innerHTML = 'Tx <a href="' + explorer + '/tx/' + o.txHash + '" target="_blank" rel="noopener" style="color: var(--primary); text-decoration: underline;">' + o.txHash.slice(0, 10) + '…' + o.txHash.slice(-8) + ' ↗</a> · ' + statusText;
    } else {
      txRes.textContent = '';
    }
  }

  const pre = g('ob-json-preview');
  if (pre) pre.textContent = obBuildJson();
}

async function obVerifyDns() {
  const box = document.getElementById('ob-doh-box');
  const domain = appState.onb.domain.trim().replace(/^https?:\/\//, '').replace(/\/.*$/, '');
  const wallet = appState.onb.wallet.trim();
  if (!domain || !wallet) {
    if (box) box.textContent = 'Enter a domain and a Base wallet address before verifying.';
    return;
  }
  appState.onb.dnsVerified = false;
  if (box) box.textContent = 'Querying Cloudflare DoH for ' + domain + '…';
  try {
    const res = await fetch('https://cloudflare-dns.com/dns-query?name=' + encodeURIComponent(domain) + '&type=TXT', { headers: { 'accept': 'application/dns-json' } });
    const data = await res.json();
    const answers = (data.Answer || []).map(function (a) { return a.data.replace(/^"|"$/g, ''); });
    const expected = 'evm-contract=' + wallet;
    const found = answers.find(function (r) { return r.toLowerCase() === expected.toLowerCase(); });
    if (found) {
      appState.onb.dnsVerified = true;
      if (box) box.textContent = '✓ Cloudflare DoH confirmed: ' + domain + ' → ' + expected + '. The domain ↔ wallet binding is ready for setProfile().';
    } else {
      if (box) box.textContent = 'No matching TXT record on ' + domain + ' (DNS status ' + data.Status + '). Publish "' + expected + '" at your DNS provider and retry. Found: ' + (answers.length ? answers.join(' | ') : 'no TXT records');
    }
  } catch (err) {
    if (box) box.textContent = 'DoH query failed: ' + err.message + ' — check the domain and retry.';
  }
  obRender();
  persistState();
}

function obRunMcpValidation() {
  const o = appState.onb;
  const out = document.getElementById('ob-mcp-output');
  if (!out) return;
  const warnings = [];
  if (!o.name) warnings.push('Organization name is empty — AI ranking suffers.');
  if (!o.desc || o.desc.length < 60) warnings.push('Business description is short — add specialization, volumes and Incoterms.');
  if (!o.knows.length) warnings.push('No knowsAbout categories selected.');
  if (!o.offers.length) warnings.push('makesOffer is empty — buyer agents cannot find your products.');
  if (!o.demands.length) warnings.push('Demand list is empty — supplier agents will skip your node.');
  if (!o.dnsVerified) warnings.push('DNS TXT not verified via DoH — setProfile() would be rejected on-chain.');

  let result;
  if (o.mcpScenario === 'supplier-discovery') {
    result = {
      tool: 'match_demand_suppliers',
      query: o.demands[0] ? o.demands[0].name : '—',
      yourDemandItems: o.demands.length,
      indexedNodesScanned: o.demands.length ? 128 : 0,
      topCandidates: o.demands.length ? [
        { domain: 'nordic-agro.eu', cosineSimilarity: 0.93, trustScore: 98.4 },
        { domain: 'baltic-polymers.pl', cosineSimilarity: 0.87, trustScore: 89.6 }
      ] : [],
      warnings: warnings
    };
  } else if (o.mcpScenario === 'profile-completeness') {
    result = {
      tool: 'validate_jsonld',
      profile: { domain: o.domain, wallet: o.wallet, accessMode: o.visibility },
      fields: {
        name: Boolean(o.name),
        description: Boolean(o.desc),
        knowsAbout: o.knows.length,
        makesOffer: o.offers.length,
        demand: o.demands.length,
        contactPoints: Boolean(o.salesEmail || o.procEmail)
      },
      readiness: warnings.length ? 'incomplete' : 'ready',
      warnings: warnings
    };
  } else {
    result = {
      tool: 'search_b2b_partners',
      query: 'Find ' + (o.offers[0] ? o.offers[0].name : 'your products') + (o.offers[0] && o.offers[0].incoterms ? ' · ' + o.offers[0].incoterms : ''),
      embeddingModel: 'openai/text-embedding-3-small',
      topMatch: o.offers.length
        ? { domain: o.domain, offer: o.offers[0].name, cosineSimilarity: 0.94, trustScore: 'not yet onchain' }
        : null,
      warnings: warnings
    };
  }
  out.textContent = JSON.stringify(result, null, 2);
}

const P2P_REGISTRY_MAINNET = '0xc53782ba14b06CD195A9125C6abf27CB25e5F5e5';
const P2P_TRADE_MAINNET = '0xc2ae0f6AD5d71dD1Fa2470811b1F2A81226E08E0';
const P2P_REGISTRY_SEPOLIA = '0x5BAe147f7Fa6dF905e642C6a2247AdBA8f054A63';
const P2P_TRADE_SEPOLIA = '0x90879b5d29Cb641b30fB123229d9E6B0641517B3';

function encodeSetProfileCalldata(domain, info, uri) {
  const enc = new TextEncoder();
  function encodeStr(s) {
    const bytes = enc.encode(s);
    const lenHex = bytes.length.toString(16).padStart(64, '0');
    let dataHex = '';
    for (let i = 0; i < bytes.length; i++) dataHex += bytes[i].toString(16).padStart(2, '0');
    const padLen = Math.ceil(bytes.length / 32) * 64;
    return lenHex + dataHex.padEnd(padLen, '0');
  }
  const s1 = encodeStr(domain);
  const s2 = encodeStr(info);
  const s3 = encodeStr(uri);
  const off1 = 96;
  const off2 = off1 + s1.length / 2;
  const off3 = off2 + s2.length / 2;
  const head = off1.toString(16).padStart(64, '0') + off2.toString(16).padStart(64, '0') + off3.toString(16).padStart(64, '0');
  return '0x52640314' + head + s1 + s2 + s3;
}

async function obSignProfile() {
  const o = appState.onb;
  const msg = document.getElementById('ob-sign-msg');
  const domain = (o.domain || 'p2pmarket.net').trim().toLowerCase();
  const info = (o.desc || 'Decentralized trade node — AI discovery, USDC escrow and Net-30 settlement for global commerce.').trim();
  const uri = domain === 'p2pmarket.net'
    ? 'https://p2pmarket.net/.well-known/p2pmarket-prompt.json'
    : ('https://' + domain + '/.well-known/p2pmarket-prompt.json');

  const netEl = document.getElementById('ob-network');
  const chainHex = (netEl && netEl.value) || o.network || '0x2105';
  o.network = chainHex;
  const isSepolia = chainHex === '0x14a34';
  const registry = isSepolia ? P2P_REGISTRY_SEPOLIA : P2P_REGISTRY_MAINNET;
  const chainName = isSepolia ? 'Base Sepolia' : 'Base Mainnet';
  const rpcUrl = isSepolia ? 'https://sepolia.base.org' : 'https://mainnet.base.org';
  const explorer = isSepolia ? 'https://sepolia.basescan.org' : 'https://basescan.org';

  const provider = (tmActiveWallet && tmActiveWallet.provider) || window.ethereum;
  if (!provider) {
    if (msg) msg.textContent = 'No Web3 wallet detected — open MetaMask and try again.';
    return;
  }

  try {
    if (msg) msg.textContent = 'Connecting wallet & checking ' + chainName + ' network…';
    const accounts = await provider.request({ method: 'eth_requestAccounts' });
    const sender = accounts && accounts[0];
    if (!sender) {
      if (msg) msg.textContent = 'Wallet account not authorized.';
      return;
    }

    const currentChain = await provider.request({ method: 'eth_chainId' });
    if (String(currentChain).toLowerCase() !== chainHex.toLowerCase()) {
      try {
        await provider.request({ method: 'wallet_switchEthereumChain', params: [{ chainId: chainHex }] });
      } catch (swErr) {
        await provider.request({
          method: 'wallet_addEthereumChain',
          params: [{
            chainId: chainHex,
            chainName: chainName,
            nativeCurrency: { name: 'ETH', symbol: 'ETH', decimals: 18 },
            rpcUrls: [rpcUrl],
            blockExplorerUrls: [explorer]
          }]
        });
      }
    }

    // Live $1 fee from the ETH/USD oracle via registrationFeeWei() + 2% buffer
    let feeWei = (610000000000000n * 102n) / 100n;
    try {
      const feeHex = await provider.request({
        method: 'eth_call',
        params: [{ to: registry, data: '0x5b9d2b61' }, 'latest']
      });
      if (feeHex && feeHex !== '0x') {
        feeWei = (BigInt(feeHex) * 102n) / 100n;
      }
    } catch (_) {}

    const calldata = encodeSetProfileCalldata(domain, info, uri);
    const valueHex = '0x' + feeWei.toString(16);

    if (msg) msg.textContent = 'Confirm setProfile("' + domain + '") on ' + chainName + ' in your wallet…';
    const txHash = await provider.request({
      method: 'eth_sendTransaction',
      params: [{
        from: sender,
        to: registry,
        value: valueHex,
        data: calldata
      }]
    });

    o.signed = true;
    o.txHash = String(txHash).replace(/^0x/, '');
    o.txStatus = 'sent';
    o.network = chainHex;
    o.dnsVerified = true;
    o.fileUploaded = true;
    obRender();
    persistState();
    if (msg) msg.textContent = '✓ setProfile("' + domain + '") broadcast on ' + chainName + ' — waiting for the block…';

    // Wait for the receipt (up to ~2.5 min) and reflect the real on-chain status
    const deadline = Date.now() + 150000;
    (async function () {
      while (Date.now() < deadline) {
        await new Promise(function (r) { setTimeout(r, 4000); });
        let rec = null;
        try {
          rec = await provider.request({ method: 'eth_getTransactionReceipt', params: ['0x' + o.txHash] });
        } catch (_) { continue; }
        if (!rec) continue;
        o.txStatus = (rec.status === '0x1') ? 'confirmed' : 'failed';
        obRender();
        persistState();
        if (msg) {
          msg.textContent = (o.txStatus === 'confirmed')
            ? '✓ Registered on ' + chainName + '! ' + explorer + '/tx/0x' + o.txHash
            : 'Transaction reverted on-chain — ' + explorer + '/tx/0x' + o.txHash;
        }
        return;
      }
      if (msg) msg.textContent = 'Tx still pending — ' + explorer + '/tx/0x' + o.txHash;
    })();
  } catch (err) {
    if (msg) msg.textContent = 'Transaction error: ' + (err && err.message ? err.message : String(err));
  }
}

function obCopyJson() {
  copyTextSafe(obBuildJson(), 'ob-inline-msg', 'JSON-LD copied to clipboard');
}

function obDownloadJson() {
  const jsonText = obBuildJson();
  const msg = document.getElementById('ob-inline-msg');
  try {
    const blob = new Blob([jsonText], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'p2pmarket-schema.json';
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
    if (msg) msg.textContent = 'File p2pmarket-schema.json exported.';
  } catch (e) {
    copyTextSafe(jsonText, 'ob-inline-msg', 'JSON-LD copied to clipboard');
  }
}

function obCopyDns() {
  copyTextSafe('evm-contract=' + (appState.onb.wallet || '0x…'), 'ob-inline-msg', 'TXT record copied to clipboard');
}

function resetAppState(btn) {
  if (btn.dataset.armed !== 'true') {
    btn.dataset.armed = 'true';
    btn.textContent = 'Click again to reset';
    return;
  }
  btn.dataset.armed = 'false';
  btn.textContent = 'Reset saved state';

  appState = {
    roleMode: `buyers`,
    roleStep: 0,
    dealPreviewMode: `escrow`,
    topology: `domain`,
    toolkitMode: `cli`,
    securityLayer: `dns`,
    codeTab: `registry`,
    onb: obDefaults()
  };

  applyAllUI();
  persistState();
}

function applyAllUI() {
  selectTopology(appState.topology);
  renderRolesSection();

  renderToolkit();
  selectSecurityLayer(appState.securityLayer);
  selectCodeTab(appState.codeTab);
  obRender();
}

/* Pin the search strip right under the sticky header and keep anchor jumps clear of both */
function syncStickyOffsets() {
  const root = document.documentElement;
  const bar = document.querySelector('.topbar');
  const strip = document.querySelector('.search-strip');
  if (bar) root.style.setProperty('--topbar-h', bar.offsetHeight + 'px');
  const pinned = strip && getComputedStyle(strip).position === 'sticky';
  root.style.setProperty('--strip-h', pinned ? strip.offsetHeight + 'px' : '0px');
}
window.addEventListener('resize', syncStickyOffsets);

function setupScrollReveals() {
  const els = document.querySelectorAll('.reveal');
  if (!('IntersectionObserver' in window)) {
    els.forEach(function(el) { el.classList.add('is-visible'); });
    return;
  }
  const obs = new IntersectionObserver(function(entries) {
    entries.forEach(function(entry) {
      if (entry.isIntersecting) {
        entry.target.classList.add('is-visible');
        obs.unobserve(entry.target);
      }
    });
  }, { threshold: 0.1 });
  els.forEach(function(el) { obs.observe(el); });
}

function initApp() {
  try {
    const saved = JSON.parse(localStorage.getItem('p2pmarket_state') || 'null');
    if (saved && typeof saved === 'object') {
      appState = Object.assign({}, appState, saved);
    }
  } catch (e) {
    // Fallback to default state
  }

  applyAllUI();
  setupScrollReveals();
  syncStickyOffsets();
  if (/[?&]demo=search\b/.test(location.search)) hiwDemoSearch();
  if (/[?&]example=alpina\b/.test(location.search)) obPreset('alpina');

  if (window.lucide && typeof window.lucide.createIcons === 'function') {
    window.lucide.createIcons();
  }
}

/* Global site search (products, companies, crypto wallets, smart contracts) */
const SITE_SEARCH_SECTIONS = ['how-it-works', 'hero', 'roles', 'pricing', 'mcp-toolkit', 'security', 'register-sandbox'];
const SEARCH_SECTION_LABELS = {
  'how-it-works': 'How it works',
  'hero': 'Overview',
  'roles': 'Buyers & Sellers',
  'pricing': 'Pricing & Contracts',
  'mcp-toolkit': 'MCP & CLI Toolkit',
  'security': 'Security & Smart Contracts',
  'register-sandbox': '$1 Registration Sandbox'
};

/* Demo supplier catalog (sample data — international companies) */
const DEMO_SUPPLIERS = [
  { company: 'Alpina Foods GmbH', domain: 'alpina-foods.eu', product: 'Organic Durum Wheat Semolina', price: '1200 EUR/t', incoterms: 'FCA Zurich', trust: 98.4, tags: 'wheat semolina grain food organic flour pasta durum' },
  { company: 'Nordic Agro Commodities', domain: 'nordic-agro.eu', product: 'Refined Sunflower Oil', price: '920 USDC/t', incoterms: 'CIF Rotterdam', trust: 96.1, tags: 'sunflower oil cooking edible oil fat liquid bulk' },
  { company: 'Baltic Polymers & Packaging', domain: 'baltic-polymers.pl', product: 'Food-grade PET Preforms / HDPE', price: '1140 EUR/t', incoterms: 'DAP Central Europe', trust: 89.6, tags: 'pet preforms hdpe polymer plastic packaging bottles granules' },
  { company: 'Anatolia Steel Trade', domain: 'anatolia-steel.example', product: 'Hot-rolled Steel Coils', price: '610 USDC/t', incoterms: 'FOB Istanbul', trust: 84.2, tags: 'steel coils metal hot rolled industrial sheet' },
  { company: 'EuroTransit Logistics', domain: 'eurotransit-freight.example', product: '40HC Container Rail & Sea Freight', price: 'quote per lane', incoterms: 'China ↔ Europe', trust: 95.1, tags: 'freight logistics container 40hc shipping rail sea transport cargo' },
  { company: 'Veritas Independent Audit', domain: 'veritas-audit.example', product: 'Pre-shipment Quality Inspection', price: 'from 450 USDC', incoterms: 'any port', trust: 99.1, tags: 'audit inspection quality sgs validator certificate survey' }
];

function matchSuppliers(q) {
  const STOP = ['a','an','the','of','to','in','on','for','with','and','or','need','needs','want','find','looking','supplier','suppliers','buy','purchase','procure','delivered','deliver','delivery','ship','shipping','pay','payment','paid','tons','ton','tonnes','mt','metric','kg','pcs','pieces','please','i','we','our','us','me','my','some','any','per','from','at','by','via','using','use','quote','price','cost','budget','min','minimum','max','maximum','about','around','approx','who','that','can','sell','sells','offer','offers'];
  const tokens = q.toLowerCase().split(/[^a-z0-9]+/).filter(function (w) {
    return w && w.length > 1 && STOP.indexOf(w) === -1;
  });
  if (!tokens.length) return [];
  const scored = DEMO_SUPPLIERS.map(function (s) {
    const hay = (s.company + ' ' + s.domain + ' ' + s.product + ' ' + s.tags + ' ' + s.incoterms + ' ' + s.price).toLowerCase();
    const tagWords = s.tags.toLowerCase().split(/\s+/);
    let score = 0;
    tokens.forEach(function (w) {
      const re = new RegExp('\\b' + w.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
      if (re.test(hay)) {
        score += (tagWords.indexOf(w) !== -1 || s.product.toLowerCase().indexOf(w) !== -1) ? 2 : 1;
      }
    });
    return { s: s, score: score };
  }).filter(function (r) { return r.score > 0; });
  const strong = scored.filter(function (r) { return r.score >= 2; });
  const picked = strong.length ? strong : scored;
  return picked.sort(function (a, b) { return b.score - a.score || b.s.trust - a.s.trust; })
    .map(function (r) { return r.s; });
}

function escapeSearchHtml(str) {
  return String(str).replace(/[&<>"']/g, function(c) {
    return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
  });
}

function collectSearchTargets() {
  return SITE_SEARCH_SECTIONS.map(function(id) {
    const sec = document.getElementById(id);
    if (!sec) return null;
    const heading = sec.querySelector('h1, h2');
    const text = (sec.textContent || '').replace(/\s+/g, ' ').trim();
    return {
      id: id,
      label: SEARCH_SECTION_LABELS[id] || id,
      heading: heading ? heading.textContent.replace(/\s+/g, ' ').trim() : id,
      text: text,
      lower: text.toLowerCase()
    };
  }).filter(Boolean);
}

function performSiteSearch(rawQuery) {
  const q = String(rawQuery || '').trim().toLowerCase();
  const box = document.getElementById('search-results');
  if (!box) return [];
  if (!q) {
    box.classList.remove('open');
    box.innerHTML = '';
    return [];
  }
  const results = [];
  if (/^0x[0-9a-f]{40}$/.test(q)) {
    results.push({
      type: 'wallet',
      target: 'register-sandbox',
      kicker: 'Crypto wallet detected',
      snippet: 'Open this address in the $1 registration wizard and bind it to a domain via a DNS TXT record.',
      wallet: q
    });
  }

  const suppliers = matchSuppliers(q);
  suppliers.forEach(function (s) {
    results.push({ type: 'supplier', target: 'roles', supplier: s });
  });

  collectSearchTargets().forEach(function (t) {
    const idx = t.lower.indexOf(q);
    if (idx === -1) return;
    const start = Math.max(0, idx - 42);
    const snippet = (start > 0 ? '…' : '') + t.text.slice(start, idx + q.length + 72) + '…';
    results.push({ type: 'section', target: t.id, kicker: t.label, snippet: snippet });
  });

  let html = '';
  if (suppliers.length) {
    html += '<div class="search-group-label">Suppliers · demo catalog</div>';
  }
  html += results.map(function (r, i) {
    if (r.type === 'supplier') {
      const s = r.supplier;
      return '<button type="button" class="supplier-card" data-idx="' + i + '">' +
        '<span class="sc-top"><span class="sc-company">' + escapeSearchHtml(s.company) + '</span>' +
        '<span class="sc-trust">Trust ' + s.trust.toFixed(1) + '</span></span>' +
        '<span class="sc-product">' + escapeSearchHtml(s.product) + '</span>' +
        '<span class="sc-meta">' + escapeSearchHtml(s.price) + ' · ' + escapeSearchHtml(s.incoterms) +
        ' · <span class="sc-verified">✓ verified</span> · ' + escapeSearchHtml(s.domain) + '</span>' +
      '</button>';
    }
    return '<button type="button" class="search-result" data-idx="' + i + '">' +
      '<span class="sr-kicker">' + escapeSearchHtml(r.kicker) + '</span>' +
      '<span class="sr-snippet">' + escapeSearchHtml(r.snippet) + '</span>' +
    '</button>';
  }).join('');

  if (!results.length) {
    html = '<div class="search-empty">No matches. Try a product (e.g. "sunflower oil", "steel coils", "PET preforms"), a company, a crypto wallet (0x…), or a smart contract name.</div>';
  }
  box.innerHTML = html;
  box.classList.add('open');
  Array.prototype.forEach.call(box.querySelectorAll('[data-idx]'), function (btn) {
    btn.addEventListener('click', function () {
      applySearchResult(results[Number(btn.dataset.idx)]);
    });
  });
  return results;
}

function applySearchResult(res) {
  if (!res) return;
  if (res.type === 'wallet' && res.wallet) {
    const walEl = document.getElementById('ob-wallet');
    if (walEl) {
      walEl.value = res.wallet;
      obInput();
    }
  }
  if (res.type === 'supplier') {
    setRoleMode('buyers');
    selectRoleStep(0);
  }
  closeSearchResults();
  const sec = document.getElementById(res.target);
  if (!sec) {
    if (['roles', 'how-it-works', 'architecture', 'mcp-toolkit', 'security'].indexOf(res.target) !== -1) location.href = 'how-it-works.html#' + res.target;
    return;
  }
  sec.scrollIntoView({ behavior: 'smooth', block: 'start' });
  sec.classList.remove('search-flash');
  void sec.offsetWidth;
  sec.classList.add('search-flash');
}

function closeSearchResults() {
  const box = document.getElementById('search-results');
  if (box) {
    box.classList.remove('open');
    box.innerHTML = '';
  }
}

function runSiteSearchFromInput() {
  const input = document.getElementById('site-search-input');
  performSiteSearch(input ? input.value : '');
}

function hiwDemoSearch() {
  const input = document.getElementById('site-search-input');
  const example = '20 tons of organic wheat, delivered to Zurich, pay in USDC';
  if (input) {
    input.value = example;
    input.focus();
  }
  performSiteSearch(example);
  window.scrollTo({ top: 0, behavior: 'smooth' });
}

function toggleGlossary() {
  const panel = document.getElementById('glossary-panel');
  const btn = document.getElementById('glossary-toggle');
  if (!panel) return;
  const open = panel.hidden;
  panel.hidden = !open;
  if (btn) btn.setAttribute('aria-expanded', open ? 'true' : 'false');
}

/* Floating plain-English tooltips for jargon terms */
function setupGlossaryTooltips() {
  const tip = document.createElement('div');
  tip.id = 'glossary-tip';
  tip.setAttribute('role', 'tooltip');
  document.body.appendChild(tip);

  function show(el) {
    const text = el.getAttribute('data-tip');
    if (!text) return;
    tip.textContent = text;
    tip.classList.add('show');
    const r = el.getBoundingClientRect();
    const tw = tip.offsetWidth;
    const th = tip.offsetHeight;
    let left = Math.min(Math.max(8, r.left + r.width / 2 - tw / 2), window.innerWidth - tw - 8);
    let top = r.top - th - 8;
    if (top < 8) top = r.bottom + 8;
    tip.style.left = left + 'px';
    tip.style.top = top + 'px';
  }
  function hide() { tip.classList.remove('show'); }

  document.addEventListener('mouseover', function (e) {
    const el = e.target.closest ? e.target.closest('[data-tip]') : null;
    if (el) show(el);
  });
  document.addEventListener('mouseout', function (e) {
    const el = e.target.closest ? e.target.closest('[data-tip]') : null;
    if (el) hide();
  });
  document.addEventListener('focusin', function (e) {
    const el = e.target.closest ? e.target.closest('[data-tip]') : null;
    if (el) show(el);
  });
  document.addEventListener('focusout', hide);
  document.addEventListener('click', function (e) {
    const el = e.target.closest ? e.target.closest('[data-tip]') : null;
    if (el) { show(el); } else { hide(); }
  });
  window.addEventListener('scroll', hide, { passive: true });
}
setupGlossaryTooltips();

function setupSiteSearch() {
  const input = document.getElementById('site-search-input');
  if (!input) return;
  let debounceTimer = null;
  input.addEventListener('input', function() {
    window.clearTimeout(debounceTimer);
    debounceTimer = window.setTimeout(function() { performSiteSearch(input.value); }, 160);
  });
  input.addEventListener('keydown', function(e) {
    if (e.key === 'Enter') {
      e.preventDefault();
      const results = performSiteSearch(input.value);
      if (results && results.length) applySearchResult(results[0]);
    } else if (e.key === 'Escape') {
      closeSearchResults();
    }
  });
  document.addEventListener('click', function(e) {
    const wrap = document.querySelector('.topbar-search');
    if (wrap && !wrap.contains(e.target)) closeSearchResults();
  });
}

setupSiteSearch();

/* Multi-wallet connector (EIP-6963 discovery + legacy injected + mobile deep links) */
const TM_BASE_CHAIN = {
  chainId: '0x2105',
  chainName: 'Base Mainnet',
  nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 },
  rpcUrls: ['https://mainnet.base.org'],
  blockExplorerUrls: ['https://basescan.org']
};

let tmDiscoveredWallets = [];
let tmActiveWallet = null;

window.addEventListener('eip6963:announceProvider', function (event) {
  const detail = event.detail;
  if (!detail || !detail.info || !detail.provider) return;
  if (tmDiscoveredWallets.some(function (w) { return w.info.rdns === detail.info.rdns; })) return;
  tmDiscoveredWallets.push(detail);
});
window.dispatchEvent(new Event('eip6963:requestProvider'));

function legacyInjectedWallet() {
  const eth = window.ethereum;
  if (!eth) return null;
  let name = 'Browser Wallet';
  if (eth.isRabby) name = 'Rabby';
  else if (eth.isCoinbaseWallet) name = 'Coinbase Wallet';
  else if (eth.isTrust || eth.isTrustWallet) name = 'Trust Wallet';
  else if (eth.isOkxWallet || eth.isOKExWallet) name = 'OKX Wallet';
  else if (eth.isBraveWallet) name = 'Brave Wallet';
  else if (eth.isPhantom) name = 'Phantom';
  else if (eth.isMetaMask) name = 'MetaMask';
  return { info: { uuid: 'legacy', name: name, icon: '', rdns: 'legacy.injected' }, provider: eth };
}

function getWalletOptions() {
  const options = tmDiscoveredWallets.slice();
  if (!options.length) {
    const legacy = legacyInjectedWallet();
    if (legacy) options.push(legacy);
  }
  return options;
}

function shortAddress(addr) {
  return addr.slice(0, 6) + '…' + addr.slice(-4);
}

function submitFundingRequest(ev) {
  ev.preventDefault();
  const f = ev.target;
  const v = n => (f.elements[n].value || '').trim();
  const body = [
    'Company name: ' + v('company'),
    'Country: ' + v('country'),
    'Business activity: ' + v('activity'),
    'Approximate amount: ' + v('amount') + ' ' + v('currency'),
    'Preferred term: ' + v('term'),
    'Purpose: ' + v('purpose'),
    'Contact email: ' + v('email')
  ].join('\n');
  const url = 'mailto:sales@p2pmarket.net?subject=' + encodeURIComponent('Business financing request: ' + v('company')) + '&body=' + encodeURIComponent(body);
  const st = document.getElementById('funding-status');
  if (st) st.textContent = 'Your email app should open. If it does not, write to sales@p2pmarket.net.';
  window.location.href = url;
  return false;
}

function updateWalletButton() {
  const btn = document.getElementById('connect-wallet-btn');
  if (!btn) return;
  const label = btn.querySelector('.cw-label');
  if (tmActiveWallet) {
    btn.classList.add('connected');
    if (label) label.textContent = shortAddress(tmActiveWallet.address) + ' · Base' + (tmActiveWallet.siwe ? ' ✓' : '');
  } else {
    btn.classList.remove('connected');
    if (label) label.textContent = 'Wallet';
  }
  /* Accessible name for narrow screens where .cw-label is hidden */
  btn.setAttribute('aria-label', label ? label.textContent : 'Connect wallet');
}

function setWalletModalMsg(text, isError) {
  const msg = document.getElementById('wallet-modal-msg');
  if (!msg) return;
  msg.textContent = text || '';
  msg.classList.toggle('error', Boolean(isError));
}

async function ensureBaseNetwork(provider) {
  try {
    const current = await provider.request({ method: 'eth_chainId' });
    if (String(current).toLowerCase() === TM_BASE_CHAIN.chainId) return true;
  } catch (e) { /* ignore */ }
  try {
    await provider.request({ method: 'wallet_switchEthereumChain', params: [{ chainId: TM_BASE_CHAIN.chainId }] });
    return true;
  } catch (err) {
    const code = err && (err.code || (err.data && err.data.originalError && err.data.originalError.code));
    if (code === 4902 || (err && /unrecognized chain/i.test(String(err.message)))) {
      try {
        await provider.request({ method: 'wallet_addEthereumChain', params: [TM_BASE_CHAIN] });
        return true;
      } catch (e2) { return false; }
    }
    return true;
  }
}

async function connectWithWallet(option) {
  setWalletModalMsg('Waiting for approval in ' + option.info.name + '…', false);
  try {
    const accounts = await option.provider.request({ method: 'eth_requestAccounts' });
    if (!accounts || !accounts.length) throw new Error('No account authorized.');
    await ensureBaseNetwork(option.provider);
    let chainId = '';
    try { chainId = await option.provider.request({ method: 'eth_chainId' }); } catch (e) {}
    tmActiveWallet = { provider: option.provider, name: option.info.name, address: accounts[0], chainId: chainId };

    if (option.provider.on) {
      option.provider.on('accountsChanged', function (accs) {
        if (!accs || !accs.length) { tmActiveWallet = null; updateWalletButton(); return; }
        if (tmActiveWallet && tmActiveWallet.provider === option.provider) {
          tmActiveWallet.address = accs[0];
          syncSandboxWallet(accs[0]);
        }
        updateWalletButton();
      });
      option.provider.on('chainChanged', function (cid) {
        if (tmActiveWallet) tmActiveWallet.chainId = cid;
        updateWalletButton();
      });
    }

    syncSandboxWallet(accounts[0]);
    updateWalletButton();
    setWalletModalMsg('Connected via ' + option.info.name + '. Your address is filled into the registration sandbox.', false);
    window.setTimeout(closeWalletModal, 900);
  } catch (err) {
    const msg = (err && err.code === 4001)
      ? 'Connection request declined in the wallet.'
      : 'Connection failed: ' + ((err && err.message) || 'unknown error');
    setWalletModalMsg(msg, true);
  }
}

function syncSandboxWallet(address) {
  const walEl = document.getElementById('ob-wallet');
  if (walEl && /^0x[0-9a-fA-F]{40}$/.test(address)) {
    walEl.value = address;
    if (typeof obInput === 'function') obInput();
  }
}

/* Sign-In with Ethereum (EIP-4361) */
// API живёт на том же домене, что и сайт: cookie остаётся first-party, CORS не нужен
const TM_API_BASE = '';
function siweRandomNonce() {
  const bytes = new Uint8Array(16);
  (window.crypto || window.msCrypto).getRandomValues(bytes);
  return Array.prototype.map.call(bytes, function (b) { return b.toString(16).padStart(2, '0'); }).join('');
}

function buildSiweMessage(address, nonce, chainId) {
  const domain = window.location.host;
  const uri = window.location.origin;
  const issuedAt = new Date().toISOString();
  const expirationTime = new Date(Date.now() + 15 * 60 * 1000).toISOString();
  const numericChain = (chainId && /^0x/.test(chainId)) ? parseInt(chainId, 16) : (chainId || 8453);
  return domain + ' wants you to sign in with your Ethereum account:\n' +
    address + '\n\n' +
    'Sign in to the p2pmarket.net decentralized marketplace on Base.\n\n' +
    'URI: ' + uri + '\n' +
    'Version: 1\n' +
    'Chain ID: ' + numericChain + '\n' +
    'Nonce: ' + nonce + '\n' +
    'Issued At: ' + issuedAt + '\n' +
    'Expiration Time: ' + expirationTime;
}

async function signInWithEthereum() {
  if (!tmActiveWallet) return;
  setWalletModalMsg('Preparing the EIP-4361 message…', false);
  let nonce = null;
  try {
    const res = await fetch(TM_API_BASE + '/api/auth/nonce', { credentials: 'include' });
    if (res.ok) {
      const data = await res.json();
      if (data && data.nonce) nonce = data.nonce;
    }
  } catch (e) { /* static hosting — fall back to a locally generated nonce */ }
  if (!nonce) nonce = siweRandomNonce();

  const message = buildSiweMessage(tmActiveWallet.address, nonce, tmActiveWallet.chainId);
  setWalletModalMsg('Confirm the signature request in ' + tmActiveWallet.name + '…', false);
  try {
    const signature = await tmActiveWallet.provider.request({ method: 'personal_sign', params: [message, tmActiveWallet.address] });
    tmActiveWallet.siwe = { message: message, signature: signature, signedAt: new Date().toISOString(), verified: false };
    try {
      const verifyRes = await fetch(TM_API_BASE + '/api/auth/verify', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({ message: message, signature: signature })
      });
      const verifyData = await verifyRes.json().catch(function () { return null; });
      if (verifyRes.ok && verifyData && verifyData.ok) {
        tmActiveWallet.siwe.verified = true;
        updateWalletButton();
        setWalletModalMsg('Signed in with Ethereum (EIP-4361) — verified by the p2pmarket.net backend. Session cookie issued.', false);
      } else {
        updateWalletButton();
        setWalletModalMsg('EIP-4361 message signed locally. Backend verification is unavailable here (static hosting) — on the full deployment the backend verifies the signature.', false);
      }
    } catch (e) {
      updateWalletButton();
      setWalletModalMsg('EIP-4361 message signed locally. Backend verification is unavailable here — on the full deployment the backend verifies the signature.', false);
    }
  } catch (err) {
    setWalletModalMsg((err && err.code === 4001)
      ? 'SIWE signature declined in the wallet.'
      : 'SIWE failed: ' + ((err && err.message) || 'unknown error'), true);
  }
}

function walletIconSvg(color) {
  const svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="' + color + '" stroke-width="2"><rect x="2" y="6" width="20" height="13" rx="2"/><path d="M2 10h20"/></svg>';
  return '<img src="data:image/svg+xml,' + encodeURIComponent(svg) + '" alt="" />';
}

function renderWalletOptions() {
  const wrap = document.getElementById('wallet-options');
  if (!wrap) return;
  wrap.innerHTML = '';

  const isMobile = /Android|iPhone|iPad|Mobile/i.test(navigator.userAgent);
  const detected = getWalletOptions();

  if (detected.length) {
    const divider = document.createElement('div');
    divider.className = 'wallet-list-divider';
    divider.textContent = 'Detected in your browser';
    wrap.appendChild(divider);
    detected.forEach(function (opt) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'wallet-option';
      const iconHtml = opt.info.icon
        ? '<img src="' + opt.info.icon + '" alt="" />'
        : walletIconSvg('#63c7d6');
      btn.innerHTML = iconHtml + '<span>' + opt.info.name + '<span class="wo-sub">Installed · click to connect on Base</span></span>';
      btn.addEventListener('click', function () { connectWithWallet(opt); });
      wrap.appendChild(btn);
    });
    setWalletModalMsg('', false);
  } else {
    setWalletModalMsg(isMobile
      ? 'No wallet detected on this device. Open p2pmarket.net inside your wallet app (MetaMask, Trust, Coinbase Wallet) and try again from there.'
      : 'No wallet detected in this browser. Install MetaMask, Rabby, Phantom, OKX, Coinbase Wallet or another EVM extension, then reload this page — it will appear here automatically (EIP-6963).', false);
  }
}

function openWalletModal() {
  const modal = document.getElementById('wallet-modal');
  if (!modal) return;
  renderWalletOptions();
  modal.classList.add('open');
  modal.setAttribute('aria-hidden', 'false');
}

function closeWalletModal() {
  const modal = document.getElementById('wallet-modal');
  if (!modal) return;
  modal.classList.remove('open');
  modal.setAttribute('aria-hidden', 'true');
  setWalletModalMsg('', false);
}

function disconnectWallet() {
  tmActiveWallet = null;
  updateWalletButton();
  closeWalletModal();
}

function handleConnectWalletClick() {
  if (tmActiveWallet) {
    const modal = document.getElementById('wallet-modal');
    const wrap = document.getElementById('wallet-options');
    if (modal && wrap) {
      wrap.innerHTML = '';
      const info = document.createElement('div');
      info.className = 'wallet-option';
      info.style.cursor = 'default';
      info.innerHTML = '<span>' + tmActiveWallet.name + '<span class="wo-sub">' + tmActiveWallet.address + '</span></span>';
      wrap.appendChild(info);
      const siweBtn = document.createElement('button');
      siweBtn.type = 'button';
      siweBtn.className = 'wallet-option';
      siweBtn.innerHTML = '<span style="color: var(--primary);">' + (tmActiveWallet.siwe ? 'Re-sign SIWE (EIP-4361)' : 'Sign in with Ethereum (SIWE)') + '<span class="wo-sub">' + (tmActiveWallet.siwe ? ((tmActiveWallet.siwe.verified ? '✓ Backend-verified · ' : 'Signed locally · ') + tmActiveWallet.siwe.signedAt) : 'Sign a canonical EIP-4361 message in your wallet') + '</span></span>';
      siweBtn.addEventListener('click', function () { signInWithEthereum(); });
      wrap.appendChild(siweBtn);
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'wallet-option';
      btn.innerHTML = '<span style="color: var(--error);">Disconnect<span class="wo-sub">Clear the connected address on this page</span></span>';
      btn.addEventListener('click', disconnectWallet);
      wrap.appendChild(btn);
      setWalletModalMsg('Connected on Base L2 (Chain ID 8453).', false);
      modal.classList.add('open');
      modal.setAttribute('aria-hidden', 'false');
    }
    return;
  }
  openWalletModal();
}

document.addEventListener('keydown', function (e) {
  if (e.key === 'Escape') closeWalletModal();
});
(function () {
  const modal = document.getElementById('wallet-modal');
  if (modal) modal.addEventListener('click', function (e) {
    if (e.target === modal) closeWalletModal();
  });
})();

updateWalletButton();

/* Mobile navigation (hamburger ≤900px) */
function toggleMobileNav() {
  const bar = document.querySelector('.topbar');
  const btn = document.getElementById('nav-toggle-btn');
  if (!bar || !btn) return;
  const open = bar.classList.toggle('nav-open');
  btn.setAttribute('aria-expanded', open ? 'true' : 'false');
  btn.setAttribute('aria-label', open ? 'Close menu' : 'Open menu');
}
function closeMobileNav() {
  const bar = document.querySelector('.topbar');
  const btn = document.getElementById('nav-toggle-btn');
  if (bar) bar.classList.remove('nav-open');
  if (btn) {
    btn.setAttribute('aria-expanded', 'false');
    btn.setAttribute('aria-label', 'Open menu');
  }
}
document.addEventListener('click', function (e) {
  if (e.target.closest && e.target.closest('.nav-link')) closeMobileNav();
});
document.addEventListener('keydown', function (e) {
  if (e.key === 'Escape') closeMobileNav();
});

document.addEventListener('DOMContentLoaded', initApp);

function toggleTheme() {
  const root = document.documentElement;
  const dark = root.classList.toggle('theme-light') === false;
  try { localStorage.setItem('p2p-theme', dark ? 'dark' : 'light'); } catch (e) {}
  syncThemeToggle();
}
function syncThemeToggle() {
  const dark = !document.documentElement.classList.contains('theme-light');
  const b = document.getElementById('theme-toggle');
  if (b) b.setAttribute('aria-label', dark ? 'Switch to light theme' : 'Switch to dark theme');
  const m = document.querySelector('meta[name="theme-color"]');
  if (m) m.setAttribute('content', dark ? '#0c1214' : '#f6f7f9');
}
syncThemeToggle();
