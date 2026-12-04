// SPDX-License-Identifier: Apache-2.0
/** What a writer reads about one recipient of a sent message. */
export type DeliveryState = { status: string; errorCode: string | null; remoteStatus?: string | null };

const reasons: Record<string, string> = {
  REMOTE_BOUNCE: 'refusé par le serveur du destinataire',
  SMTP_RECIPIENT_REJECTED: 'adresse refusée par le serveur du destinataire',
  RETRIES_EXHAUSTED: 'serveur du destinataire injoignable, essais épuisés',
  EXTERNAL_SEND_DISABLED: 'envoi externe fermé par l’administrateur',
  ACCESS_REVOKED: 'accès à la boîte retiré',
  LOCAL_RECIPIENT_UNAVAILABLE: 'adresse inconnue sur ce serveur',
  LOCAL_RECIPIENT_NOT_ENABLED: 'destinataire sans clé publiée',
  RELAY_POLICY_DENIED: 'refusé par la politique d’envoi',
  RELAY_MESSAGE_TOO_LARGE: 'message trop volumineux',
  SMTP_ACCEPTANCE_UNCERTAIN: 'remise incertaine',
};

export function deliveryLabel(state: DeliveryState): string {
  const code = state.remoteStatus ? ` (${state.remoteStatus})` : '';
  if (state.errorCode === 'REMOTE_DELAYED') return `remise retardée par le serveur du destinataire${code}, il réessaie`;
  if (state.status === 'sent') return 'remis au serveur du destinataire';
  if (state.status === 'queued' || state.status === 'sending') return state.errorCode ? 'nouvel essai prévu' : 'en cours d’envoi';
  if (state.status === 'uncertain') return 'remise incertaine : un nouvel essai peut créer un doublon';
  return `échec : ${reasons[state.errorCode ?? ''] ?? state.errorCode ?? 'raison inconnue'}${code}`;
}
