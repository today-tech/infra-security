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

package infra.security.oauth2.server.authorization.oidc;

import org.jspecify.annotations.Nullable;

import java.net.URL;
import java.util.List;

import infra.util.Assert;
import infra.security.oauth2.core.ClaimAccessor;
import infra.security.oauth2.core.oidc.OidcIdToken;
import infra.security.oauth2.jose.jws.JwsAlgorithm;
import infra.security.oauth2.jwt.Jwt;
import infra.security.oauth2.server.authorization.OAuth2AuthorizationServerMetadataClaimAccessor;

/**
 * A {@link ClaimAccessor} for the "claims" that can be returned in the OpenID Provider
 * Configuration Response.
 *
 * @author Daniel Garnier-Moiroux
 * @author Joe Grandja
 * @see ClaimAccessor
 * @see OAuth2AuthorizationServerMetadataClaimAccessor
 * @see OidcProviderMetadataClaimNames
 * @see OidcProviderConfiguration
 * @see <a target="_blank" href=
 * "https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata">3. OpenID
 * Provider Metadata</a>
 */
public interface OidcProviderMetadataClaimAccessor extends OAuth2AuthorizationServerMetadataClaimAccessor {

  /**
   * Returns the Subject Identifier types supported {@code (subject_types_supported)}.
   *
   * @return the Subject Identifier types supported
   */
  default List<String> getSubjectTypes() {
    List<String> subjectTypes = getClaimAsStringList(OidcProviderMetadataClaimNames.SUBJECT_TYPES_SUPPORTED);
    Assert.notNull(subjectTypes, "subjectTypes is required");
    return subjectTypes;
  }

  /**
   * Returns the {@link JwsAlgorithm JWS} signing algorithms supported for the
   * {@link OidcIdToken ID Token} to encode the claims in a {@link Jwt}
   * {@code (id_token_signing_alg_values_supported)}.
   *
   * @return the {@link JwsAlgorithm JWS} signing algorithms supported for the
   * {@link OidcIdToken ID Token}
   */
  default List<String> getIdTokenSigningAlgorithms() {
    List<String> idTokenSigningAlgorithms = getClaimAsStringList(
            OidcProviderMetadataClaimNames.ID_TOKEN_SIGNING_ALG_VALUES_SUPPORTED);
    Assert.notNull(idTokenSigningAlgorithms, "idTokenSigningAlgorithms is required");
    return idTokenSigningAlgorithms;
  }

  /**
   * Returns the {@code URL} of the OpenID Connect 1.0 UserInfo Endpoint
   * {@code (userinfo_endpoint)}.
   *
   * @return the {@code URL} of the OpenID Connect 1.0 UserInfo Endpoint
   */
  default @Nullable URL getUserInfoEndpoint() {
    return getClaimAsURL(OidcProviderMetadataClaimNames.USER_INFO_ENDPOINT);
  }

  /**
   * Returns the {@code URL} of the OpenID Connect 1.0 End Session Endpoint
   * {@code (end_session_endpoint)}.
   *
   * @return the {@code URL} of the OpenID Connect 1.0 End Session Endpoint
   */
  default URL getEndSessionEndpoint() {
    URL endSessionEndpoint = getClaimAsURL(OidcProviderMetadataClaimNames.END_SESSION_ENDPOINT);
    Assert.notNull(endSessionEndpoint, "endSessionEndpoint is required");
    return endSessionEndpoint;
  }

}
