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

package infra.security.web.webauthn.authentication;

import org.jspecify.annotations.Nullable;

import java.io.Serial;

import infra.util.Assert;
import infra.security.authentication.AbstractAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.core.authority.AuthorityUtils;
import infra.security.web.webauthn.management.RelyingPartyAuthenticationRequest;

/**
 * An {@link Authentication} used in
 * {@link WebAuthnAuthenticationProvider} for authenticating via WebAuthn.
 *
 * @author Rob Winch
 */
public class WebAuthnAuthenticationRequestToken extends AbstractAuthenticationToken {

  @Serial
  private static final long serialVersionUID = -1682693433877522403L;

  private final RelyingPartyAuthenticationRequest webAuthnRequest;

  /**
   * Creates a new instance.
   *
   * @param webAuthnRequest the {@link RelyingPartyAuthenticationRequest} to use for
   * authentication. Cannot be null.
   */
  public WebAuthnAuthenticationRequestToken(RelyingPartyAuthenticationRequest webAuthnRequest) {
    super(AuthorityUtils.NO_AUTHORITIES);
    Assert.notNull(webAuthnRequest, "webAuthnRequest is required");
    this.webAuthnRequest = webAuthnRequest;
  }

  /**
   * Gets the {@link RelyingPartyAuthenticationRequest}
   *
   * @return the {@link RelyingPartyAuthenticationRequest}
   */
  public RelyingPartyAuthenticationRequest getWebAuthnRequest() {
    return this.webAuthnRequest;
  }

  @Override
  public void setAuthenticated(boolean authenticated) {
    Assert.isTrue(!authenticated, "Cannot set this token to trusted");
    super.setAuthenticated(authenticated);
  }

  @Override
  public Object getCredentials() {
    return this.webAuthnRequest.getPublicKey();
  }

  @Override
  public @Nullable Object getPrincipal() {
    return this.webAuthnRequest.getPublicKey().getResponse().getUserHandle();
  }

}
