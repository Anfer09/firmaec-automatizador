import { useState } from 'react';
import { Upload, Lock, CheckCircle, Download } from 'lucide-react';
import axios from 'axios';

function App() {
  const [pdfFiles, setPdfFiles] = useState<File[]>([]);
  const [p12File, setP12File] = useState<File | null>(null);
  const [password, setPassword] = useState('');
  const [isVerified, setIsVerified] = useState(false);
  const [isSigning, setIsSigning] = useState(false);
  const [resultUrl, setResultUrl] = useState<string | null>(null);

  const handlePdfDrop = (e: React.DragEvent) => {
    e.preventDefault();
    const files = Array.from(e.dataTransfer.files).filter(f => f.type === 'application/pdf');
    setPdfFiles(prev => [...prev, ...files]);
  };

  const handleP12Drop = (e: React.DragEvent) => {
    e.preventDefault();
    const file = e.dataTransfer.files[0];
    if (!file) return;

    const lowerName = file.name.toLowerCase();
    if (lowerName.endsWith('.p12') || lowerName.endsWith('.pfx')) {
      setP12File(file);
    } else {
      alert('El certificado debe ser un archivo .p12 o .pfx');
    }
  };

  const verifyCertificate = async () => {
    if (!p12File || !password) return alert('Falta archivo .p12 o contraseña');
    const formData = new FormData();
    formData.append('p12', p12File);
    formData.append('password', password);

    try {
      const res = await axios.post('http://localhost:8090/api/cert/verify', formData);
      if (res.data.valid) {
        setIsVerified(true);
        alert('✅ Certificado válido');
      } else {
        alert('❌ Certificado inválido o contraseña incorrecta');
      }
    } catch (error: any) {
      const message =
        error?.response?.data?.message ||
        error?.message ||
        'Error al verificar certificado';
      alert(message);
      setIsVerified(false);
    }
  };

  const startSigning = async () => {
    if (pdfFiles.length === 0 || !p12File || !isVerified) return;
    setIsSigning(true);

    const formData = new FormData();
    pdfFiles.forEach(file => formData.append('files', file));
    formData.append('p12', p12File);
    formData.append('password', password);

    try {
      const res = await axios.post('http://localhost:8090/api/sign/bulk', formData, {
        responseType: 'blob'
      });

      const url = URL.createObjectURL(res.data);
      setResultUrl(url);

      const a = document.createElement('a');
      a.href = url;
      a.download = 'documentos-firmados.zip';
      a.click();
    } catch (error: any) {
      const message =
        error?.response?.data?.message ||
        error?.message ||
        'Error al firmar los documentos';
      alert(message);
    } finally {
      setIsSigning(false);
    }
  };

  return (
    <div className="min-h-screen bg-zinc-950 p-8">
      <div className="max-w-4xl mx-auto">
        <h1 className="text-5xl font-bold text-center mb-12 bg-gradient-to-r from-blue-400 to-emerald-400 bg-clip-text text-transparent">
          FirmaEC Automatizador Militar
        </h1>

        {/* Zona PDFs */}
        <div
          onDrop={handlePdfDrop}
          onDragOver={e => e.preventDefault()}
          className="border-2 border-dashed border-zinc-700 rounded-3xl p-16 text-center mb-8 hover:border-blue-500 transition-colors cursor-pointer"
        >
          <Upload className="mx-auto mb-6 text-blue-500" size={72} />
          <p className="text-3xl font-semibold mb-2">Arrastra tus PDFs aquí</p>
          <p className="text-zinc-400 text-xl">{pdfFiles.length} documentos cargados</p>
        </div>

        <div className="grid grid-cols-2 gap-6">
          {/* .p12 */}
          <div
            onDrop={handleP12Drop}
            onDragOver={e => e.preventDefault()}
            className="border border-zinc-700 rounded-3xl p-10 hover:border-emerald-500 transition-colors"
          >
            <Lock className="mx-auto mb-6 text-emerald-500" size={64} />
            <p className="text-center text-2xl">
              {p12File ? `✅ ${p12File.name}` : 'Arrastra tu archivo .p12'}
            </p>
          </div>

          {/* Contraseña */}
          <div className="border border-zinc-700 rounded-3xl p-10">
            <input
              type="password"
              value={password}
              onChange={e => setPassword(e.target.value)}
              className="w-full bg-zinc-900 border border-zinc-700 focus:border-blue-500 rounded-3xl px-8 py-6 text-2xl outline-none"
              placeholder="Contraseña del .p12"
            />
          </div>
        </div>

        <div className="flex gap-6 mt-12">
          <button
            onClick={verifyCertificate}
            disabled={!p12File || !password}
            className="flex-1 bg-emerald-600 hover:bg-emerald-700 disabled:bg-zinc-700 py-8 rounded-3xl text-3xl font-semibold flex items-center justify-center gap-4 transition-all"
          >
            <CheckCircle size={32} /> Verificar Certificado
          </button>

          <button
            onClick={startSigning}
            disabled={!isVerified || pdfFiles.length === 0}
            className="flex-1 bg-blue-600 hover:bg-blue-700 disabled:bg-zinc-700 py-8 rounded-3xl text-3xl font-semibold flex items-center justify-center gap-4 transition-all"
          >
            {isSigning ? 'Firmando...' : '🚀 FIRMAR TODO EL PACK'}
          </button>
        </div>

        {resultUrl && (
          <div className="mt-12 text-center">
            <a
              href={resultUrl}
              download="documentos-firmados.zip"
              className="inline-flex items-center gap-4 bg-green-600 hover:bg-green-700 px-12 py-6 rounded-3xl text-2xl font-semibold"
            >
              <Download size={32} /> Descargar ZIP firmado
            </a>
          </div>
        )}
      </div>
    </div>
  );
}

export default App;
