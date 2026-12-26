/*
 * Copyright 2004-present the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package infra.security.web.webauthn.management;

import infra.util.Assert;

import infra.security.web.webauthn.api.AuthenticatorAttestationResponse;
import infra.security.web.webauthn.api.PublicKeyCredential;

/**
 * Submitted by a client to request registration of a new credential.
 *
 * @author Rob Winch
 */
public class RelyingPartyPublicKey {

  private final PublicKeyCredential<AuthenticatorAttestationResponse> credential;

  private final String label;

  /**
   * Creates a new instance.
   *
   * @param credential the credential
   * @param label a human readable label that will be associated to the credential
   */
  public RelyingPartyPublicKey(PublicKeyCredential<AuthenticatorAttestationResponse> credential, String label) {
    Assert.notNull(credential, "credential is required");
    Assert.notNull(label, "label is required");
    this.credential = credential;
    this.label = label;
  }

  public PublicKeyCredential<AuthenticatorAttestationResponse> getCredential() {
    return this.credential;
  }

  public String getLabel() {
    return this.label;
  }

}
