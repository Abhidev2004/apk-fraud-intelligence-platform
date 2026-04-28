import { useRef, useState, useCallback } from 'react';
import { UploadCloud, FileWarning, CheckCircle, X } from 'lucide-react';
import clsx from 'clsx';
import { Button, Spinner } from '@/components/ui';
import { uploadAPK } from '@/utils/api';

const MAX_MB = 100;
const ACCEPTED = '.apk';

export default function APKUploader({ onUploadComplete }) {
  const inputRef = useRef(null);
  const [dragging, setDragging] = useState(false);
  const [file, setFile] = useState(null);
  const [progress, setProgress] = useState(0);
  const [uploading, setUploading] = useState(false);
  const [error, setError] = useState(null);
  const [done, setDone] = useState(false);

  const validateFile = (f) => {
    if (!f.name.endsWith('.apk')) return 'Only .apk files are accepted.';
    if (f.size > MAX_MB * 1024 * 1024) return `File exceeds ${MAX_MB} MB limit.`;
    return null;
  };

  const handleFile = useCallback((f) => {
    const err = validateFile(f);
    if (err) { setError(err); return; }
    setFile(f);
    setError(null);
    setDone(false);
    setProgress(0);
  }, []);

  const onDrop = useCallback((e) => {
    e.preventDefault();
    setDragging(false);
    const f = e.dataTransfer.files?.[0];
    if (f) handleFile(f);
  }, [handleFile]);

  const onInputChange = (e) => {
    const f = e.target.files?.[0];
    if (f) handleFile(f);
  };

  const handleUpload = async () => {
    if (!file) return;
    setUploading(true);
    setError(null);
    try {
      const fd = new FormData();
      fd.append('file', file);
      const res = await uploadAPK(fd, setProgress);
      const sha256 = res.data?.data?.sha256 || res.data?.sha256;
      setDone(true);
      onUploadComplete?.(sha256, file.name);
    } catch (err) {
      setError(err.message || 'Upload failed — check that the backend is running.');
    } finally {
      setUploading(false);
    }
  };

  const reset = () => {
    setFile(null); setProgress(0); setError(null); setDone(false);
    if (inputRef.current) inputRef.current.value = '';
  };

  return (
    <div className="flex flex-col gap-4">
      {/* Drop zone */}
      <div
        className={clsx(
          'relative flex flex-col items-center justify-center gap-4 rounded-2xl border-2 border-dashed p-10 cursor-pointer transition-all duration-200',
          dragging
            ? 'border-[var(--primary)] bg-[var(--primary-dim)]'
            : 'border-[var(--border)] hover:border-[var(--primary)] hover:bg-[var(--primary-dim)]',
          done && 'border-[var(--success)] bg-[var(--success-dim)]'
        )}
        onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
        onDragLeave={() => setDragging(false)}
        onDrop={onDrop}
        onClick={() => !file && inputRef.current?.click()}
      >
        <input
          ref={inputRef}
          type="file"
          accept={ACCEPTED}
          className="hidden"
          onChange={onInputChange}
        />

        {done ? (
          <>
            <CheckCircle size={40} style={{ color: 'var(--success)' }} />
            <p className="text-sm font-semibold" style={{ color: 'var(--success)' }}>
              Upload complete — analysis queued
            </p>
          </>
        ) : file ? (
          <>
            <UploadCloud size={40} style={{ color: 'var(--primary)' }} />
            <div className="text-center">
              <p className="text-sm font-semibold" style={{ color: 'var(--text)' }}>{file.name}</p>
              <p className="text-xs mt-1" style={{ color: 'var(--muted)' }}>
                {(file.size / 1024 / 1024).toFixed(2)} MB
              </p>
            </div>
          </>
        ) : (
          <>
            <div
              className="w-14 h-14 rounded-2xl flex items-center justify-center"
              style={{ background: 'var(--primary-dim)' }}
            >
              <UploadCloud size={28} style={{ color: 'var(--primary)' }} />
            </div>
            <div className="text-center">
              <p className="text-sm font-semibold" style={{ color: 'var(--text)' }}>
                Drop APK here or <span style={{ color: 'var(--primary)' }}>browse</span>
              </p>
              <p className="text-xs mt-1" style={{ color: 'var(--muted)' }}>
                .apk files only · max {MAX_MB} MB
              </p>
            </div>
          </>
        )}

        {file && !done && (
          <button
            onClick={(e) => { e.stopPropagation(); reset(); }}
            className="absolute top-3 right-3 w-6 h-6 rounded-full flex items-center justify-center hover:bg-[var(--surface-2)] transition-colors"
            style={{ color: 'var(--muted)' }}
          >
            <X size={13} />
          </button>
        )}
      </div>

      {/* Error */}
      {error && (
        <div className="flex items-start gap-2 p-3 rounded-xl text-xs" style={{ background: 'var(--danger-dim)', color: 'var(--danger)', border: '1px solid rgba(239,68,68,0.3)' }}>
          <FileWarning size={14} className="flex-shrink-0 mt-0.5" />
          {error}
        </div>
      )}

      {/* Progress bar */}
      {uploading && (
        <div className="space-y-1.5">
          <div className="flex justify-between text-xs" style={{ color: 'var(--muted)' }}>
            <span>Uploading…</span>
            <span className="font-mono">{progress}%</span>
          </div>
          <div className="h-1.5 rounded-full overflow-hidden" style={{ background: 'var(--surface-2)' }}>
            <div
              className="h-full rounded-full transition-all duration-300"
              style={{ width: `${progress}%`, background: 'var(--primary)' }}
            />
          </div>
        </div>
      )}

      {/* Action buttons */}
      <div className="flex gap-3">
        <Button
          variant="primary"
          onClick={handleUpload}
          loading={uploading}
          disabled={!file || done}
          icon={UploadCloud}
          className="flex-1"
        >
          {done ? 'Uploaded' : 'Analyze APK'}
        </Button>
        {(file || done) && (
          <Button variant="ghost" onClick={reset} disabled={uploading}>
            Reset
          </Button>
        )}
      </div>
    </div>
  );
}
