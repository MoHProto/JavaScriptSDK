export type MoHProtoRequest = {
  /**
   * Path portion of the request URL (no origin, includes leading slash).
   */
  path: string;

  /**
   * Raw request body (if present).
   */
  body: string;

  /**
   * Optional subject / identity of the requester.
   */
  sub?: string;
};
