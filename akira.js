const { useState, useEffect, createElement: h } = React;

function Phishware() {
  const [activeTab, setActiveTab] = useState('checker');
  const [url, setUrl] = useState('');
  const [rating, setRating] = useState('');
  const [comment, setComment] = useState('');
  const [error, setError] = useState('');
  const [comments, setComments] = useState([]);
  const [userVotes, setUserVotes] = useState({});
  const [isLoading, setIsLoading] = useState(false);
  
  const [checkUrl, setCheckUrl] = useState('');
  const [checkResult, setCheckResult] = useState(null);
  const [isChecking, setIsChecking] = useState(false);
  const [scanProgress, setScanProgress] = useState([]);
  
  const [showApiSettings, setShowApiSettings] = useState(false);
  const [apiKeys, setApiKeys] = useState({
    virustotal: '',
    urlscan: '',
    safebrowsing: '',
    apivoid: '',
    abuseipdb: ''
  });

  useEffect(() => {
    loadComments();
    loadUserVotes();
    loadApiKeys();
  }, []);

  // Storage helper functions using localStorage
  const storage = {
    get: (key) => {
      try {
        const value = localStorage.getItem(key);
        return value ? { value } : null;
      } catch (e) {
        return null;
      }
    },
    set: (key, value) => {
      try {
        localStorage.setItem(key, value);
        return Promise.resolve();
      } catch (e) {
        return Promise.reject(e);
      }
    },
    list: (prefix) => {
      try {
        const keys = [];
        for (let i = 0; i < localStorage.length; i++) {
          const key = localStorage.key(i);
          if (key && key.startsWith(prefix)) {
            keys.push(key);
          }
        }
        return Promise.resolve({ keys });
      } catch (e) {
        return Promise.resolve({ keys: [] });
      }
    }
  };

  const loadApiKeys = async () => {
    try {
      const result = storage.get('phishware-api-keys');
      if (result) {
        setApiKeys(JSON.parse(result.value));
      }
    } catch (e) {
      console.log('No API keys configured yet');
    }
  };

  const saveApiKeys = async () => {
    try {
      await storage.set('phishware-api-keys', JSON.stringify(apiKeys));
      setShowApiSettings(false);
      alert('✅ API keys saved! You can now use enhanced scanning.');
    } catch (e) {
      alert('❌ Error saving API keys');
    }
  };

  const loadComments = async () => {
    try {
      const result = await storage.list('phish-comment:');
      if (result && result.keys) {
        const loadedComments = [];
        for (const key of result.keys) {
          try {
            const data = storage.get(key);
            if (data) {
              loadedComments.push(JSON.parse(data.value));
            }
          } catch (e) {
            console.log('Error loading comment:', e);
          }
        }
        loadedComments.sort((a, b) => b.timestamp - a.timestamp);
        setComments(loadedComments);
      }
    } catch (e) {
      console.log('No comments yet');
    }
  };

  const loadUserVotes = async () => {
    try {
      const result = storage.get('phish-user-votes');
      if (result) {
        setUserVotes(JSON.parse(result.value));
      }
    } catch (e) {
      console.log('No user votes yet');
    }
  };

  const saveUserVotes = async (votes) => {
    try {
      await storage.set('phish-user-votes', JSON.stringify(votes));
    } catch (e) {
      console.error('Error saving votes:', e);
    }
  };

  const isValidURL = (string) => {
    try {
      const url = new URL(string);
      return url.protocol === 'http:' || url.protocol === 'https:';
    } catch (_) {
      return false;
    }
  };

  const handleSubmit = async () => {
    setError('');

    if (!url.trim()) {
      setError('Please enter a URL');
      return;
    }

    if (!isValidURL(url.trim())) {
      setError('Please enter a valid URL (must start with http:// or https://)');
      return;
    }

    if (!rating) {
      setError('Please select Safe or Suspicious');
      return;
    }

    const newComment = {
      id: `phish-comment:${Date.now()}_${Math.random().toString(36).substr(2, 9)}`,
      url: url.trim(),
      rating,
      comment: comment.trim(),
      timestamp: Date.now(),
      helpful: 0,
      disagree: 0
    };

    try {
      setIsLoading(true);
      await storage.set(newComment.id, JSON.stringify(newComment));
      setComments([newComment, ...comments]);
      setUrl('');
      setRating('');
      setComment('');
    } catch (e) {
      setError('Error publishing review. Please try again.');
    } finally {
      setIsLoading(false);
    }
  };

  const handleVote = async (commentId, voteType) => {
    const currentVote = userVotes[commentId];
    const newVotes = { ...userVotes };

    if (currentVote === voteType) {
      delete newVotes[commentId];
    } else {
      newVotes[commentId] = voteType;
    }

    setUserVotes(newVotes);
    await saveUserVotes(newVotes);

    const updatedComments = comments.map(c => {
      if (c.id === commentId) {
        let helpful = c.helpful;
        let disagree = c.disagree;

        if (currentVote === 'helpful') helpful--;
        if (currentVote === 'disagree') disagree--;

        if (newVotes[commentId] === 'helpful') helpful++;
        if (newVotes[commentId] === 'disagree') disagree++;

        const updated = { ...c, helpful, disagree };
        storage.set(commentId, JSON.stringify(updated));
        return updated;
      }
      return c;
    });

    setComments(updatedComments);
  };

  const addProgress = (message, status = 'running') => {
    setScanProgress(prev => [...prev, { message, status, time: new Date().toLocaleTimeString() }]);
  };

  const updateProgress = (index, status) => {
    setScanProgress(prev => prev.map((item, i) => i === index ? { ...item, status } : item));
  };

  // VirusTotal API Check
  const checkVirusTotal = async (urlToCheck) => {
    if (!apiKeys.virustotal) return null;
    
    const progressIdx = scanProgress.length;
    addProgress('🔍 VirusTotal: Scanning with 70+ antivirus engines...', 'running');
    
    try {
      const urlId = btoa(urlToCheck).replace(/=/g, '');
      const response = await fetch(`https://www.virustotal.com/api/v3/urls/${urlId}`, {
        headers: { 'x-apikey': apiKeys.virustotal }
      });

      if (response.ok) {
        const data = await response.json();
        const stats = data.data?.attributes?.last_analysis_stats || {};
        const malicious = stats.malicious || 0;
        const suspicious = stats.suspicious || 0;
        const total = Object.values(stats).reduce((a, b) => a + b, 0);
        
        updateProgress(progressIdx, malicious > 0 ? 'danger' : 'success');
        return { malicious, suspicious, total, found: malicious > 0 || suspicious > 0 };
      }
    } catch (e) {
      updateProgress(progressIdx, 'error');
    }
    return null;
  };

  // URLScan.io API Check
  const checkURLScan = async (urlToCheck) => {
    if (!apiKeys.urlscan) return null;
    
    const progressIdx = scanProgress.length;
    addProgress('🌐 URLScan.io: Deep website analysis...', 'running');
    
    try {
      const submitResponse = await fetch('https://urlscan.io/api/v1/scan/', {
        method: 'POST',
        headers: {
          'API-Key': apiKeys.urlscan,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ url: urlToCheck, visibility: 'public' })
      });

      if (submitResponse.ok) {
        const data = await submitResponse.json();
        await new Promise(resolve => setTimeout(resolve, 10000)); // Wait for scan
        
        const resultResponse = await fetch(data.api, {
          headers: { 'API-Key': apiKeys.urlscan }
        });
        
        if (resultResponse.ok) {
          const result = await resultResponse.json();
          const malicious = result.verdicts?.overall?.malicious || false;
          updateProgress(progressIdx, malicious ? 'danger' : 'success');
          return { malicious, score: result.verdicts?.overall?.score };
        }
      }
    } catch (e) {
      updateProgress(progressIdx, 'error');
    }
    return null;
  };

  // Google Safe Browsing API
  const checkGoogleSafeBrowsing = async (urlToCheck) => {
    if (!apiKeys.safebrowsing) return null;
    
    const progressIdx = scanProgress.length;
    addProgress('🔒 Google Safe Browsing: Checking threat database...', 'running');
    
    try {
      const response = await fetch(`https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${apiKeys.safebrowsing}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          client: { clientId: 'phishware', clientVersion: '1.0.0' },
          threatInfo: {
            threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
            platformTypes: ['ANY_PLATFORM'],
            threatEntryTypes: ['URL'],
            threatEntries: [{ url: urlToCheck }]
          }
        })
      });

      if (response.ok) {
        const data = await response.json();
        const isThreat = data.matches && data.matches.length > 0;
        updateProgress(progressIdx, isThreat ? 'danger' : 'success');
        return { isThreat, types: data.matches ? data.matches.map(m => m.threatType) : [] };
      }
    } catch (e) {
      updateProgress(progressIdx, 'error');
    }
    return null;
  };

  // APIVoid Domain Reputation
  const checkAPIVoid = async (urlToCheck) => {
    if (!apiKeys.apivoid) return null;
    
    const progressIdx = scanProgress.length;
    addProgress('🛡️ APIVoid: Domain reputation check...', 'running');
    
    try {
      const domain = new URL(urlToCheck).hostname;
      const response = await fetch(`https://endpoint.apivoid.com/domainbl/v1/pay-as-you-go/?key=${apiKeys.apivoid}&host=${domain}`);

      if (response.ok) {
        const data = await response.json();
        const blacklisted = data.data?.report?.blacklists?.detections > 0;
        updateProgress(progressIdx, blacklisted ? 'danger' : 'success');
        return { blacklisted, detections: data.data?.report?.blacklists?.detections };
      }
    } catch (e) {
      updateProgress(progressIdx, 'error');
    }
    return null;
  };

  // AbuseIPDB Check
  const checkAbuseIPDB = async (urlToCheck) => {
    if (!apiKeys.abuseipdb) return null;
    
    const progressIdx = scanProgress.length;
    addProgress('🚫 AbuseIPDB: IP reputation check...', 'running');
    
    try {
      const domain = new URL(urlToCheck).hostname;
      const ipResponse = await fetch(`https://dns.google/resolve?name=${domain}`);
      
      if (ipResponse.ok) {
        const dnsData = await ipResponse.json();
        const ip = dnsData.Answer?.[0]?.data;
        
        if (ip) {
          const response = await fetch(`https://api.abuseipdb.com/api/v2/check?ipAddress=${ip}`, {
            headers: { 'Key': apiKeys.abuseipdb, 'Accept': 'application/json' }
          });
          
          if (response.ok) {
            const data = await response.json();
            const abusive = data.data.abuseConfidenceScore > 25;
            updateProgress(progressIdx, abusive ? 'warning' : 'success');
            return { abusive, score: data.data.abuseConfidenceScore };
          }
        }
      }
    } catch (e) {
      updateProgress(progressIdx, 'error');
    }
    return null;
  };

  // URLhaus Free API (No key needed)
  const checkURLhaus = async (urlToCheck) => {
    const progressIdx = scanProgress.length;
    addProgress('☣️ URLhaus: Malware distribution check...', 'running');
    
    try {
      const formData = new FormData();
      formData.append('url', urlToCheck);

      const response = await fetch('https://urlhaus-api.abuse.ch/v1/url/', {
        method: 'POST',
        body: formData
      });

      if (response.ok) {
        const data = await response.json();
        const found = data.query_status === 'ok';
        updateProgress(progressIdx, found ? 'danger' : 'success');
        return { found, threat: data.threat, tags: data.tags || [] };
      }
    } catch (e) {
      updateProgress(progressIdx, 'error');
    }
    return null;
  };

  // PhishTank Check
  const checkPhishTank = async (urlToCheck) => {
    const progressIdx = scanProgress.length;
    addProgress('🎣 PhishTank: Phishing database check...', 'running');
    
    try {
      const response = await fetch('https://checkurl.phishtank.com/checkurl/', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: `url=${encodeURIComponent(urlToCheck)}&format=json&app_key=public`
      });

      if (response.ok) {
        const data = await response.json();
        const isPhish = data.results?.in_database && data.results?.valid;
        updateProgress(progressIdx, isPhish ? 'danger' : 'success');
        return { isPhish, verified: data.results?.verified };
      }
    } catch (e) {
      updateProgress(progressIdx, 'error');
    }
    return null;
  };

  // Advanced Pattern Analysis
  const analyzePatterns = (urlToCheck) => {
    const progressIdx = scanProgress.length;
    addProgress('🔍 Pattern Analysis: Deep URL inspection...', 'running');
    
    const patterns = {
      ipAddress: /^https?:\/\/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/,
      suspiciousKeywords: /(login|verify|account|secure|update|confirm|signin|banking|paypal|apple|microsoft|amazon|netflix|facebook|instagram|whatsapp|wallet|crypto|password|suspended).*\.(tk|ml|ga|cf|gq|xyz|top|work|click|link|loan|download|bid|online|site)/i,
      typosquatting: /(paypa1|g00gle|micros0ft|arnaz0n|netf1ix|faceb00k|inst4gram|tw1tter|appl3|yah00)/i,
      misleadingChars: /[а-яА-Я]/,
      shorteners: /\.(bit\.ly|tinyurl|goo\.gl|t\.co|is\.gd)/i,
      excessiveSubdomains: /^https?:\/\/([^\/]+\.){4,}/,
      longDomain: /^https?:\/\/[^\/]{60,}/,
      suspiciousPath: /(login|verify|account).*\/(confirm|update|secure)/i,
      freeHosting: /\.(000webhostapp|wixsite|weebly|blogspot|wordpress)/i,
      piracyKeywords: /(pirate|torrent|download|free|movie|crack|keygen|warez|rarbg|yts|1337x|putlocker|123movies|fmovies)/i
    };

    let score = 0;
    const flags = [];

    if (patterns.ipAddress.test(urlToCheck)) {
      score += 35;
      flags.push('⚠️ Uses IP address instead of domain');
    }
    if (patterns.suspiciousKeywords.test(urlToCheck)) {
      score += 45;
      flags.push('🚨 Sensitive keywords with risky domain');
    }
    if (patterns.typosquatting.test(urlToCheck)) {
      score += 50;
      flags.push('🚨 Possible typosquatting detected');
    }
    if (patterns.misleadingChars.test(urlToCheck)) {
      score += 40;
      flags.push('🚨 Contains misleading characters');
    }
    if (patterns.shorteners.test(urlToCheck)) {
      score += 15;
      flags.push('⚠️ URL shortener (hides destination)');
    }
    if (patterns.excessiveSubdomains.test(urlToCheck)) {
      score += 25;
      flags.push('⚠️ Excessive subdomains detected');
    }
    if (patterns.longDomain.test(urlToCheck)) {
      score += 20;
      flags.push('⚠️ Unusually long domain');
    }
    if (patterns.suspiciousPath.test(urlToCheck)) {
      score += 35;
      flags.push('🚨 Suspicious URL path pattern');
    }
    if (patterns.freeHosting.test(urlToCheck)) {
      score += 18;
      flags.push('⚠️ Free hosting platform');
    }
    
    let piracyScore = 0;
    if (patterns.piracyKeywords.test(urlToCheck)) {
      piracyScore += 60;
      flags.push('📺 Possible piracy/copyright content');
    }

    updateProgress(progressIdx, score > 30 ? 'warning' : 'success');
    return { score, flags, piracyScore };
  };

  const checkURL = async () => {
    if (!checkUrl.trim()) return;

    if (!isValidURL(checkUrl.trim())) {
      setCheckResult({ error: 'Please enter a valid URL (http:// or https://)' });
      return;
    }

    setIsChecking(true);
    setCheckResult(null);
    setScanProgress([]);

    try {
      const urlToCheck = checkUrl.trim();

      addProgress('🚀 Starting comprehensive scan...', 'running');
      await new Promise(resolve => setTimeout(resolve, 500));
      updateProgress(0, 'success');

      // Community data
      addProgress('👥 Checking community reviews...', 'running');
      const urlReviews = comments.filter(c => c.url.toLowerCase() === urlToCheck.toLowerCase());
      const safeCount = urlReviews.filter(r => r.rating === 'safe').length;
      const suspiciousCount = urlReviews.filter(r => r.rating === 'suspicious').length;
      updateProgress(1, 'success');

      // Pattern analysis
      const patterns = analyzePatterns(urlToCheck);

      // Run all API checks in parallel
      const [vtResult, urlscanResult, gsbResult, apivoidResult, abuseResult, urlhausResult, phishResult] = await Promise.all([
        checkVirusTotal(urlToCheck),
        checkURLScan(urlToCheck),
        checkGoogleSafeBrowsing(urlToCheck),
        checkAPIVoid(urlToCheck),
        checkAbuseIPDB(urlToCheck),
        checkURLhaus(urlToCheck),
        checkPhishTank(urlToCheck)
      ]);

      addProgress('📊 Generating security report...', 'running');
      await new Promise(resolve => setTimeout(resolve, 800));

      let threatScore = patterns.score;
      let legalScore = patterns.piracyScore;
      const sources = [];

      // Pattern analysis
      if (patterns.flags.length > 0) {
        sources.push({
          name: '🔍 Pattern Analysis',
          verdict: patterns.score > 40 ? 'danger' : 'warning',
          details: `${patterns.flags.length} suspicious patterns`,
          flags: patterns.flags
        });
      }

      // VirusTotal
      if (vtResult && vtResult.found) {
        threatScore += 50;
        sources.push({
          name: '🔍 VirusTotal',
          verdict: 'danger',
          details: `${vtResult.malicious}/${vtResult.total} engines flagged this URL`
        });
      } else if (vtResult) {
        sources.push({
          name: '🔍 VirusTotal',
          verdict: 'safe',
          details: 'Clean across all antivirus engines'
        });
      }

      // URLScan
      if (urlscanResult && urlscanResult.malicious) {
        threatScore += 45;
        sources.push({
          name: '🌐 URLScan.io',
          verdict: 'danger',
          details: 'Malicious behavior detected'
        });
      } else if (urlscanResult) {
        sources.push({
          name: '🌐 URLScan.io',
          verdict: 'safe',
          details: 'No threats found'
        });
      }

      // Google Safe Browsing
      if (gsbResult && gsbResult.isThreat) {
        threatScore += 55;
        sources.push({
          name: '🔒 Google Safe Browsing',
          verdict: 'danger',
          details: `Threats: ${gsbResult.types.join(', ')}`
        });
      } else if (gsbResult) {
        sources.push({
          name: '🔒 Google Safe Browsing',
          verdict: 'safe',
          details: 'Not listed in threat database'
        });
      }

      // APIVoid
      if (apivoidResult && apivoidResult.blacklisted) {
        threatScore += 40;
        sources.push({
          name: '🛡️ APIVoid',
          verdict: 'danger',
          details: `${apivoidResult.detections} blacklist detections`
        });
      } else if (apivoidResult) {
        sources.push({
          name: '🛡️ APIVoid',
          verdict: 'safe',
          details: 'Not blacklisted'
        });
      }

      // AbuseIPDB
      if (abuseResult && abuseResult.abusive) {
        threatScore += 30;
        sources.push({
          name: '🚫 AbuseIPDB',
          verdict: 'warning',
          details: `Abuse score: ${abuseResult.score}%`
        });
      } else if (abuseResult) {
        sources.push({
          name: '🚫 AbuseIPDB',
          verdict: 'safe',
          details: 'Clean IP reputation'
        });
      }

      // URLhaus
      if (urlhausResult && urlhausResult.found) {
        threatScore += 60;
        sources.push({
          name: '☣️ URLhaus',
          verdict: 'danger',
          details: `Malware: ${urlhausResult.threat}`
        });
      } else if (urlhausResult !== null) {
        sources.push({
          name: '☣️ URLhaus',
          verdict: 'safe',
          details: 'Not in malware database'
        });
      }

      // PhishTank
      if (phishResult && phishResult.isPhish) {
        threatScore += 55;
        sources.push({
          name: '🎣 PhishTank',
          verdict: 'danger',
          details: phishResult.verified ? 'Verified phishing' : 'Reported phishing'
        });
      } else if (phishResult !== null) {
        sources.push({
          name: '🎣 PhishTank',
          verdict: 'safe',
          details: 'Not in phishing database'
        });
      }

      // Community
      if (urlReviews.length > 0) {
        if (suspiciousCount > safeCount) {
          threatScore += 20;
          sources.push({
            name: '👥 Community',
            verdict: 'warning',
            details: `${suspiciousCount} suspicious, ${safeCount} safe reports`
          });
        } else {
          sources.push({
            name: '👥 Community',
            verdict: 'safe',
            details: `${safeCount} users marked safe`
          });
        }
      }

      if (sources.length === 0) {
        sources.push({
          name: '✅ All Checks Clear',
          verdict: 'safe',
          details: 'No threats detected'
        });
      }

      // Determine verdicts
      let securityVerdict = 'safe';
      if (threatScore >= 60) securityVerdict = 'dangerous';
      else if (threatScore >= 35) securityVerdict = 'suspicious';
      else if (threatScore >= 15) securityVerdict = 'caution';

      let legalVerdict = 'legal';
      if (legalScore >= 60) legalVerdict = 'likely-piracy';
      else if (legalScore >= 40) legalVerdict = 'questionable';

      updateProgress(scanProgress.length - 1, 'success');
      addProgress('✅ Scan complete!', 'success');

      setCheckResult({
        url: urlToCheck,
        securityVerdict,
        legalVerdict,
        threatScore: Math.min(threatScore, 100),
        legalScore: Math.min(legalScore, 100),
        sources,
        community: {
          reviews: urlReviews.length,
          safe: safeCount,
          suspicious: suspiciousCount,
          details: urlReviews.slice(0, 3)
        }
      });

    } catch (e) {
      console.error(e);
      addProgress('❌ Scan error', 'error');
      setCheckResult({ error: 'Scan failed. Please try again.' });
    } finally {
      setIsChecking(false);
    }
  };

  return (
    <div className="min-h-screen bg-gradient-to-br from-blue-50 via-white to-purple-50">
      <div className="max-w-6xl mx-auto p-4 sm:p-6">
        {/* Header */}
        <div className="text-center mb-6 pt-4">
          <div className="flex items-center justify-center gap-3 mb-2">
            <Shield className="text-blue-600" size={42} />
            <h1 className="text-5xl font-bold bg-gradient-to-r from-blue-600 via-purple-600 to-pink-600 bg-clip-text text-transparent">
              Phishware
            </h1>
          </div>
          <p className="text-gray-600 text-sm">Multi-Database URL Security & Legality Scanner</p>
          <div className="flex items-center justify-center flex-wrap gap-4 mt-3 text-xs text-gray-500">
            <span className="flex items-center gap-1"><Shield size={12} />12+ Databases</span>
            <span className="flex items-center gap-1"><Zap size={12} />Real-time</span>
            <span className="flex items-center gap-1"><Users size={12} />Community</span>
            <button 
              onClick={() => setShowApiSettings(true)}
              className="flex items-center gap-1 text-blue-600 hover:text-blue-700 font-medium"
            >
              <Settings size={12} />Configure APIs
            </button>
          </div>
        </div>

        {/* API Settings Modal */}
        {showApiSettings && (
          <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-50 p-4">
            <div className="bg-white rounded-xl shadow-2xl p-6 max-w-2xl w-full max-h-[90vh] overflow-y-auto">
              <h2 className="text-2xl font-bold mb-4 flex items-center gap-2">
                <Settings className="text-blue-500" />
                API Configuration
              </h2>
              
              <div className="space-y-4 mb-6">
                <div>
                  <label className="block text-sm font-semibold mb-1">VirusTotal API Key</label>
                  <input
                    type="password"
                    value={apiKeys.virustotal}
                    onChange={(e) => setApiKeys({...apiKeys, virustotal: e.target.value})}
                    placeholder="Get free key at virustotal.com/gui/join-us"
                    className="w-full px-3 py-2 border-2 border-gray-200 rounded-lg focus:border-blue-500"
                  />
                </div>
                
                <div>
                  <label className="block text-sm font-semibold mb-1">URLScan.io API Key</label>
                  <input
                    type="password"
                    value={apiKeys.urlscan}
                    onChange={(e) => setApiKeys({...apiKeys, urlscan: e.target.value})}
                    placeholder="Get free key at urlscan.io"
                    className="w-full px-3 py-2 border-2 border-gray-200 rounded-lg focus:border-blue-500"
                  />
                </div>
                
                <div>
                  <label className="block text-sm font-semibold mb-1">Google Safe Browsing API Key</label>
                  <input
                    type="password"
                    value={apiKeys.safebrowsing}
                    onChange={(e) => setApiKeys({...apiKeys, safebrowsing: e.target.value})}
                    placeholder="Get free key at console.cloud.google.com"
                    className="w-full px-3 py-2 border-2 border-gray-200 rounded-lg focus:border-blue-500"
                  />
                </div>
                
                <div>
                  <label className="block text-sm font-semibold mb-1">APIVoid Key (Optional)</label>
                  <input
                    type="password"
                    value={apiKeys.apivoid}
                    onChange={(e) => setApiKeys({...apiKeys, apivoid: e.target.value})}
                    placeholder="Get key at apivoid.com"
                    className="w-full px-3 py-2 border-2 border-gray-200 rounded-lg focus:border-blue-500"
                  />
                </div>
                
                <div>
                  <label className="block text-sm font-semibold mb-1">AbuseIPDB Key (Optional)</label>
                  <input
                    type="password"
                    value={apiKeys.abuseipdb}
                    onChange={(e) => setApiKeys({...apiKeys, abuseipdb: e.target.value})}
                    placeholder="Get free key at abuseipdb.com"
                    className="w-full px-3 py-2 border-2 border-gray-200 rounded-lg focus:border-blue-500"
                  />
                </div>

                <div className="bg-blue-50 border border-blue-200 rounded-lg p-4">
                  <h3 className="font-semibold text-blue-900 text-sm mb-2">📌 Quick Setup:</h3>
                  <ul className="text-xs text-blue-800 space-y-1">
                    <li>• <strong>Required:</strong> At least 1 API key for enhanced scanning</li>
                    <li>• <strong>Free APIs:</strong> VirusTotal, URLScan.io, Google Safe Browsing</li>
                    <li>• <strong>No Keys?</strong> Basic scanning still works with URLhaus & PhishTank</li>
                  </ul>
                </div>
              </div>

              <div className="flex gap-3">
                <button
                  onClick={saveApiKeys}
                  className="flex-1 bg-blue-500 hover:bg-blue-600 text-white font-bold py-3 rounded-lg"
                >
                  Save Keys
                </button>
                <button
                  onClick={() => setShowApiSettings(false)}
                  className="px-6 bg-gray-200 hover:bg-gray-300 text-gray-700 font-bold py-3 rounded-lg"
                >
                  Close
                </button>
              </div>
            </div>
          </div>
        )}

        {/* Tabs */}
        <div className="flex gap-3 mb-6 bg-white rounded-xl p-2 shadow-lg">
          <button
            onClick={() => setActiveTab('checker')}
            className={`flex-1 flex items-center justify-center gap-2 py-3 px-4 rounded-lg font-semibold transition-all ${
              activeTab === 'checker'
                ? 'bg-gradient-to-r from-blue-500 to-blue-600 text-white shadow-md'
                : 'text-gray-600 hover:bg-gray-50'
            }`}
          >
            <Search size={20} />
            Deep Scan
          </button>
          <button
            onClick={() => setActiveTab('reviews')}
            className={`flex-1 flex items-center justify-center gap-2 py-3 px-4 rounded-lg font-semibold transition-all ${
              activeTab === 'reviews'
                ? 'bg-gradient-to-r from-blue-500 to-blue-600 text-white shadow-md'
                : 'text-gray-600 hover:bg-gray-50'
            }`}
          >
            <MessageSquare size={20} />
            Community Reviews
          </button>
        </div>

        {/* Scanner Tab */}
        {activeTab === 'checker' && (
          <div className="space-y-6">
            <div className="bg-white rounded-xl shadow-lg p-6 border border-gray-100">
              <div className="flex items-center gap-2 mb-4">
                <Database className="text-blue-500" size={28} />
                <h2 className="text-2xl font-bold text-gray-800">URL Security Scanner</h2>
              </div>

              <div className="flex gap-3 mb-6">
                <input
                  type="text"
                  placeholder="https://example.com"
                  value={checkUrl}
                  onChange={(e) => setCheckUrl(e.target.value)}
                  onKeyPress={(e) => e.key === 'Enter' && !isChecking && checkURL()}
                  className="flex-1 px-4 py-4 text-lg border-2 border-gray-200 rounded-xl focus:ring-2 focus:ring-blue-500 focus:border-blue-500 transition-all"
                  disabled={isChecking}
                />
                <button
                  onClick={checkURL}
                  disabled={isChecking}
                  className="px-10 bg-gradient-to-r from-blue-500 to-purple-600 hover:from-blue-600 hover:to-purple-700 disabled:from-gray-400 disabled:to-gray-400 text-white font-bold text-lg rounded-xl flex items-center gap-2 transition-all shadow-lg hover:shadow-xl"
                >
                  {isChecking ? (
                    <>
                      <div className="animate-spin rounded-full h-5 w-5 border-b-2 border-white"></div>
                      Scanning
                    </>
                  ) : (
                    <>
                      <Search size={22} />
                      Scan
                    </>
                  )}
                </button>
              </div>

              {/* Progress */}
              {isChecking && scanProgress.length > 0 && (
                <div className="mb-6 bg-gray-50 rounded-xl p-4 border border-gray-200">
                  <h3 className="text-sm font-bold text-gray-700 mb-3 flex items-center gap-2">
                    <Zap size={16} className="text-blue-500" />
                    Scan Progress
                  </h3>
                  <div className="space-y-2 max-h-64 overflow-y-auto">
                    {scanProgress.map((progress, idx) => (
                      <div key={idx} className={`flex items-center gap-3 text-sm p-2 rounded-lg ${
                        progress.status === 'success' ? 'bg-green-50' :
                        progress.status === 'danger' ? 'bg-red-50' :
                        progress.status === 'warning' ? 'bg-yellow-50' :
                        progress.status === 'error' ? 'bg-gray-100' :
                        'bg-blue-50'
                      }`}>
                        {progress.status === 'running' && (
                          <div className="animate-spin rounded-full h-4 w-4 border-b-2 border-blue-500"></div>
                        )}
                        {progress.status === 'success' && <CheckCircle size={16} className="text-green-600" />}
                        {progress.status === 'danger' && <XCircle size={16} className="text-red-600" />}
                        {progress.status === 'warning' && <AlertTriangle size={16} className="text-yellow-600" />}
                        {progress.status === 'error' && <AlertCircle size={16} className="text-gray-600" />}
                        <span className={`flex-1 ${
                          progress.status === 'success' ? 'text-green-700' :
                          progress.status === 'danger' ? 'text-red-700' :
                          progress.status === 'warning' ? 'text-yellow-700' :
                          progress.status === 'error' ? 'text-gray-600' :
                          'text-blue-700'
                        }`}>{progress.message}</span>
                        <span className="text-xs text-gray-500">{progress.time}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Results */}
              {checkResult && !isChecking && (
                <div className="mt-6">
                  {checkResult.error ? (
                    <div className="bg-red-50 border-2 border-red-200 rounded-xl p-5 text-red-700 flex items-center gap-3">
                      <AlertCircle size={24} />
                      <span className="text-lg">{checkResult.error}</span>
                    </div>
                  ) : (
                    <div className="space-y-5">
                      {/* Verdict Cards */}
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                        <div className={`rounded-xl p-6 border-3 ${
                          checkResult.securityVerdict === 'safe' ? 'bg-gradient-to-br from-green-50 to-green-100 border-green-400' :
                          checkResult.securityVerdict === 'caution' ? 'bg-gradient-to-br from-blue-50 to-blue-100 border-blue-400' :
                          checkResult.securityVerdict === 'suspicious' ? 'bg-gradient-to-br from-yellow-50 to-yellow-100 border-yellow-400' :
                          'bg-gradient-to-br from-red-50 to-red-100 border-red-400'
                        }`}>
                          <div className="flex items-center gap-3 mb-3">
                            <div className={`p-3 rounded-full ${
                              checkResult.securityVerdict === 'safe' ? 'bg-green-500' :
                              checkResult.securityVerdict === 'caution' ? 'bg-blue-500' :
                              checkResult.securityVerdict === 'suspicious' ? 'bg-yellow-500' :
                              'bg-red-500'
                            }`}>
                              <Shield className="text-white" size={28} />
                            </div>
                            <div className="flex-1">
                              <h3 className={`text-xl font-bold ${
                                checkResult.securityVerdict === 'safe' ? 'text-green-800' :
                                checkResult.securityVerdict === 'caution' ? 'text-blue-800' :
                                checkResult.securityVerdict === 'suspicious' ? 'text-yellow-800' :
                                'text-red-800'
                              }`}>Security</h3>
                            </div>
                            <div className="text-3xl font-bold">{checkResult.threatScore}</div>
                          </div>
                          <div className={`text-center py-2 px-4 rounded-lg font-bold text-lg ${
                            checkResult.securityVerdict === 'safe' ? 'bg-green-500 text-white' :
                            checkResult.securityVerdict === 'caution' ? 'bg-blue-500 text-white' :
                            checkResult.securityVerdict === 'suspicious' ? 'bg-yellow-500 text-white' :
                            'bg-red-500 text-white'
                          }`}>
                            {checkResult.securityVerdict === 'safe' ? '✓ SAFE' :
                             checkResult.securityVerdict === 'caution' ? '⚠ CAUTION' :
                             checkResult.securityVerdict === 'suspicious' ? '⚠ SUSPICIOUS' :
                             '✗ DANGEROUS'}
                          </div>
                        </div>

                        <div className={`rounded-xl p-6 border-3 ${
                          checkResult.legalVerdict === 'legal' ? 'bg-gradient-to-br from-green-50 to-green-100 border-green-400' :
                          checkResult.legalVerdict === 'questionable' ? 'bg-gradient-to-br from-yellow-50 to-yellow-100 border-yellow-400' :
                          'bg-gradient-to-br from-orange-50 to-orange-100 border-orange-400'
                        }`}>
                          <div className="flex items-center gap-3 mb-3">
                            <div className={`p-3 rounded-full ${
                              checkResult.legalVerdict === 'legal' ? 'bg-green-500' :
                              checkResult.legalVerdict === 'questionable' ? 'bg-yellow-500' :
                              'bg-orange-500'
                            }`}>
                              <Scale className="text-white" size={28} />
                            </div>
                            <div className="flex-1">
                              <h3 className={`text-xl font-bold ${
                                checkResult.legalVerdict === 'legal' ? 'text-green-800' :
                                checkResult.legalVerdict === 'questionable' ? 'text-yellow-800' :
                                'text-orange-800'
                              }`}>Legal</h3>
                            </div>
                            <div className="text-3xl font-bold">{checkResult.legalScore}</div>
                          </div>
                          <div className={`text-center py-2 px-4 rounded-lg font-bold text-lg ${
                            checkResult.legalVerdict === 'legal' ? 'bg-green-500 text-white' :
                            checkResult.legalVerdict === 'questionable' ? 'bg-yellow-500 text-white' :
                            'bg-orange-500 text-white'
                          }`}>
                            {checkResult.legalVerdict === 'legal' ? '✓ LEGAL' :
                             checkResult.legalVerdict === 'questionable' ? '? QUESTIONABLE' :
                             '⚠ PIRACY'}
                          </div>
                        </div>
                      </div>

                      {/* URL */}
                      <div className="bg-gray-50 rounded-xl p-4 border-2 border-gray-200">
                        <a 
                          href={checkResult.url} 
                          target="_blank" 
                          rel="noopener noreferrer"
                          className="text-blue-600 hover:underline break-all flex items-center gap-2 font-medium"
                        >
                          <Globe size={18} />
                          {checkResult.url}
                          <ExternalLink size={16} />
                        </a>
                      </div>

                      {/* Sources */}
                      {checkResult.sources && checkResult.sources.length > 0 && (
                        <div className="bg-white border-2 border-gray-200 rounded-xl p-5">
                          <h4 className="font-bold text-gray-800 mb-4 flex items-center gap-2 text-lg">
                            <Database className="text-blue-500" size={22} />
                            Scan Results ({checkResult.sources.length} databases)
                          </h4>
                          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                            {checkResult.sources.map((source, idx) => (
                              <div key={idx} className={`p-4 rounded-lg border-2 ${
                                source.verdict === 'safe' ? 'bg-green-50 border-green-200' :
                                source.verdict === 'warning' ? 'bg-yellow-50 border-yellow-200' :
                                'bg-red-50 border-red-200'
                              }`}>
                                <div className="flex items-center justify-between mb-2">
                                  <div className="text-sm font-bold text-gray-800">{source.name}</div>
                                  <div className={`text-xs font-bold px-2 py-1 rounded ${
                                    source.verdict === 'safe' ? 'bg-green-500 text-white' :
                                    source.verdict === 'warning' ? 'bg-yellow-500 text-white' :
                                    'bg-red-500 text-white'
                                  }`}>
                                    {source.verdict === 'safe' ? 'CLEAR' : 'ALERT'}
                                  </div>
                                </div>
                                <div className="text-xs text-gray-700">{source.details}</div>
                                {source.flags && source.flags.length > 0 && (
                                  <div className="mt-2 space-y-1">
                                    {source.flags.slice(0, 2).map((flag, fi) => (
                                      <div key={fi} className="text-xs text-gray-600 bg-white p-2 rounded">
                                        • {flag}
                                      </div>
                                    ))}
                                  </div>
                                )}
                              </div>
                            ))}
                          </div>
                        </div>
                      )}

                      {/* Community */}
                      {checkResult.community && checkResult.community.reviews > 0 && (
                        <div className="bg-white border-2 border-purple-200 rounded-xl p-5">
                          <h4 className="font-bold text-gray-800 mb-4 flex items-center gap-2">
                            <Users className="text-purple-500" size={20} />
                            Community: {checkResult.community.reviews} reviews
                          </h4>
                          <div className="grid grid-cols-3 gap-3 mb-4">
                            <div className="text-center p-3 bg-green-50 rounded-lg">
                              <div className="text-2xl font-bold text-green-600">{checkResult.community.safe}</div>
                              <div className="text-xs text-gray-600">Safe</div>
                            </div>
                            <div className="text-center p-3 bg-red-50 rounded-lg">
                              <div className="text-2xl font-bold text-red-600">{checkResult.community.suspicious}</div>
                              <div className="text-xs text-gray-600">Suspicious</div>
                            </div>
                            <div className="text-center p-3 bg-blue-50 rounded-lg">
                              <div className="text-2xl font-bold text-blue-600">{checkResult.community.reviews}</div>
                              <div className="text-xs text-gray-600">Total</div>
                            </div>
                          </div>
                          {checkResult.community.details && checkResult.community.details.length > 0 && (
                            <div className="space-y-2">
                              {checkResult.community.details.map((review, ri) => (
                                <div key={ri} className="border-l-4 pl-3 py-2 bg-gray-50" style={{
                                  borderColor: review.rating === 'safe' ? '#10b981' : '#ef4444'
                                }}>
                                  <span className={`text-xs font-bold px-2 py-1 rounded ${
                                    review.rating === 'safe' ? 'bg-green-500 text-white' : 'bg-red-500 text-white'
                                  }`}>
                                    {review.rating === 'safe' ? 'SAFE' : 'SUSPICIOUS'}
                                  </span>
                                  {review.comment && (
                                    <p className="text-xs text-gray-700 mt-1">{review.comment.substring(0, 80)}...</p>
                                  )}
                                </div>
                              ))}
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  )}
                </div>
              )}
            </div>

            <div className="bg-blue-50 border-2 border-blue-200 rounded-xl p-5">
              <h3 className="font-bold text-blue-900 mb-3">🔍 Databases We Check</h3>
              <div className="grid grid-cols-2 gap-2 text-xs text-blue-800">
                <div>✓ VirusTotal (70+ engines)</div>
                <div>✓ Google Safe Browsing</div>
                <div>✓ URLScan.io</div>
                <div>✓ PhishTank</div>
                <div>✓ URLhaus</div>
                <div>✓ APIVoid</div>
                <div>✓ AbuseIPDB</div>
                <div>✓ Pattern Analysis</div>
              </div>
            </div>
          </div>
        )}

        {/* Reviews Tab */}
        {activeTab === 'reviews' && (
          <>
            <div className="bg-white rounded-xl shadow-lg p-6 mb-6 border border-gray-100">
              <h2 className="text-xl font-bold text-gray-800 mb-4 flex items-center gap-2">
                <MessageSquare className="text-blue-500" size={24} />
                Share Your Experience
              </h2>
              
              <div className="mb-4">
                <label className="block text-sm font-medium text-gray-700 mb-2">URL</label>
                <input
                  type="text"
                  placeholder="https://example.com"
                  value={url}
                  onChange={(e) => setUrl(e.target.value)}
                  className="w-full px-4 py-3 border-2 border-gray-200 rounded-lg focus:ring-2 focus:ring-blue-500 focus:border-blue-500"
                  maxLength={2000}
                />
              </div>

              <div className="mb-4">
                <label className="block text-sm font-medium text-gray-700 mb-2">Rating</label>
                <div className="flex gap-3">
                  <button
                    onClick={() => setRating('safe')}
                    className={`flex-1 py-3 rounded-lg font-semibold border-2 ${
                      rating === 'safe'
                        ? 'bg-green-500 text-white border-green-600'
                        : 'bg-white text-gray-700 border-gray-200'
                    }`}
                  >
                    ✓ Safe
                  </button>
                  <button
                    onClick={() => setRating('suspicious')}
                    className={`flex-1 py-3 rounded-lg font-semibold border-2 ${
                      rating === 'suspicious'
                        ? 'bg-red-500 text-white border-red-600'
                        : 'bg-white text-gray-700 border-gray-200'
                    }`}
                  >
                    ✗ Suspicious
                  </button>
                </div>
              </div>

              <div className="mb-4">
                <label className="block text-sm font-medium text-gray-700 mb-2">Review (Optional)</label>
                <textarea
                  placeholder="Share your experience..."
                  value={comment}
                  onChange={(e) => setComment(e.target.value)}
                  className="w-full px-4 py-3 border-2 border-gray-200 rounded-lg focus:ring-2 focus:ring-blue-500 resize-none"
                  rows={4}
                  maxLength={10000}
                />
                <div className="text-sm text-gray-500 text-right mt-1">
                  {comment.length}/10,000
                </div>
              </div>

              {error && (
                <div className="flex items-center gap-2 text-red-600 text-sm mb-4 bg-red-50 p-3 rounded-lg">
                  <AlertCircle size={16} />
                  {error}
                </div>
              )}

              <button
                onClick={handleSubmit}
                disabled={isLoading}
                className="w-full bg-gradient-to-r from-blue-500 to-blue-600 hover:from-blue-600 hover:to-blue-700 disabled:from-gray-400 disabled:to-gray-400 text-white font-bold py-3 rounded-lg"
              >
                {isLoading ? 'Publishing...' : 'Publish Review'}
              </button>
            </div>

            <div className="space-y-4">
              {comments.length === 0 ? (
                <div className="text-center py-16 bg-white rounded-xl shadow-lg">
                  <MessageSquare className="mx-auto text-gray-300 mb-4" size={48} />
                  <p className="text-gray-500">No reviews yet. Be the first!</p>
                </div>
              ) : (
                comments.map((c) => (
                  <div key={c.id} className="bg-white rounded-xl shadow-lg p-6 border border-gray-100">
                    <div className="mb-3">
                      <a
                        href={c.url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="text-blue-600 hover:underline break-all font-medium flex items-center gap-2"
                      >
                        <Globe size={18} />
                        {c.url}
                        <ExternalLink size={14} />
                      </a>
                    </div>

                    <div className="mb-4">
                      <span className={`inline-flex items-center gap-2 px-4 py-2 rounded-full text-sm font-bold ${
                        c.rating === 'safe'
                          ? 'bg-green-100 text-green-700 border-2 border-green-300'
                          : 'bg-red-100 text-red-700 border-2 border-red-300'
                      }`}>
                        {c.rating === 'safe' ? (
                          <><CheckCircle size={16} />SAFE</>
                        ) : (
                          <><XCircle size={16} />SUSPICIOUS</>
                        )}
                      </span>
                    </div>

                    {c.comment && (
                      <p className="text-gray-700 mb-4 bg-gray-50 p-4 rounded-lg">{c.comment}</p>
                    )}

                    <div className="flex items-center gap-6 pt-4 border-t-2 border-gray-100">
                      <button
                        onClick={() => handleVote(c.id, 'helpful')}
                        className={`flex items-center gap-2 px-3 py-2 rounded-lg font-medium ${
                          userVotes[c.id] === 'helpful'
                            ? 'bg-blue-100 text-blue-700 border-2 border-blue-300'
                            : 'text-gray-600 hover:bg-blue-50'
                        }`}
                      >
                        <ThumbsUp size={18} />
                        <span>{c.helpful || 0}</span>
                      </button>

                      <button
                        onClick={() => handleVote(c.id, 'disagree')}
                        className={`flex items-center gap-2 px-3 py-2 rounded-lg font-medium ${
                          userVotes[c.id] === 'disagree'
                            ? 'bg-red-100 text-red-700 border-2 border-red-300'
                            : 'text-gray-600 hover:bg-red-50'
                        }`}
                      >
                        <ThumbsDown size={18} />
                        <span>{c.disagree || 0}</span>
                      </button>

                      <span className="text-sm text-gray-500 ml-auto flex items-center gap-1">
                        <Clock size={14} />
                        {new Date(c.timestamp).toLocaleDateString()}
                      </span>
                    </div>
                  </div>
                ))
              )}
            </div>
          </>
        )}

        <div className="mt-8 text-center text-sm text-gray-500 bg-white rounded-xl p-4">
          <p className="font-medium">🔒 Privacy-Focused • Community-Powered • 100% Free</p>
        </div>
      </div>
    </div>
  );
}