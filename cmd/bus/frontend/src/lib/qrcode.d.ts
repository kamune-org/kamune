declare module 'qrcode' {
  export function toDataURL(
    text: string,
    options: { scale: number; margin: number; errorCorrectionLevel: 'M' }
  ): Promise<string>;
}
