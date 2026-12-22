/** Browser globals available on admin pages with shared transfer support. */
declare namespace AeroFoil {
    namespace library {
        interface Progress {
            stage: 'verifying' | 'uploading' | 'processing' | 'done' | 'warning';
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
        function cancel(file: File, libraryId: string | number): Promise<void>;
    }
}
