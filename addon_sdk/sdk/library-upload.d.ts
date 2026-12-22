/** Browser globals available on admin pages with shared transfer support. */
declare namespace AeroFoil {
    namespace library {
        interface Progress {
            stage: 'verifying' | 'uploading' | 'extracting' | 'cancelling' | 'processing' | 'done' | 'warning' | 'staged' | 'claimed';
            message: string;
            loaded: number;
            total: number;
            percent: number;
            bytesPerSecond: number;
            eta: number | null;
        }
        interface Options {
            libraryId: string | number;
            concurrency?: number;
            chunkSize?: number;
            signal?: AbortSignal;
            onProgress?: (progress: Progress) => void;
        }
        interface Result {
            name: string;
            state: 'done' | 'warning';
            message: string;
        }
        function upload(file: File, options: Options): Promise<Result>;
        interface ArchiveReceipt {
            transferId: string;
            state: 'staged' | 'claimed';
            name: string;
        }
        interface ArchiveOptions extends Options {
            onStaged: (receipt: ArchiveReceipt) => Promise<void>;
        }
        function uploadArchive(file: File, options: ArchiveOptions): Promise<ArchiveReceipt>;
        function cancel(file: File, libraryId: string | number): Promise<void>;
    }
}
