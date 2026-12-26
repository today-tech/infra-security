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

package infra.security.oauth2.server.authorization.authentication;

import java.io.Serial;
import java.io.Serializable;
import java.util.Collections;
import java.util.Map;
import java.util.Objects;

import infra.util.Assert;
import infra.security.oauth2.core.ClaimAccessor;
import infra.security.oauth2.server.authorization.token.OAuth2TokenClaimNames;

/**
 * A {@link ClaimAccessor} used for the OAuth 2.0 Token Exchange Grant to represent an
 * actor in a {@link OAuth2TokenExchangeCompositeAuthenticationToken} (e.g. the
 * "delegation" use case).
 *
 * @author Steve Riesenberg
 * @see OAuth2TokenExchangeCompositeAuthenticationToken
 */
public final class OAuth2TokenExchangeActor implements ClaimAccessor, Serializable {

  @Serial
  private static final long serialVersionUID = -3966261411784615574L;

  private final Map<String, Object> claims;

  public OAuth2TokenExchangeActor(Map<String, Object> claims) {
    Assert.notNull(claims, "claims is required");
    this.claims = Collections.unmodifiableMap(claims);
  }

  @Override
  public Map<String, Object> getClaims() {
    return this.claims;
  }

  public String getIssuer() {
    String issuer = getClaimAsString(OAuth2TokenClaimNames.ISS);
    Assert.notNull(issuer, "issuer is required");
    return issuer;
  }

  public String getSubject() {
    String subject = getClaimAsString(OAuth2TokenClaimNames.SUB);
    Assert.notNull(subject, "subject is required");
    return subject;
  }

  @Override
  public boolean equals(Object obj) {
    if (!(obj instanceof OAuth2TokenExchangeActor other)) {
      return false;
    }
    return Objects.equals(this.claims, other.claims);
  }

  @Override
  public int hashCode() {
    return Objects.hash(this.claims);
  }

}
