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

import org.junit.jupiter.api.Test;

import infra.security.authentication.SecurityAssertions;
import infra.security.core.Authentication;
import infra.security.core.authority.FactorGrantedAuthority;
import infra.security.core.userdetails.PasswordEncodedUser;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.web.webauthn.api.AuthenticatorAssertionResponse;
import infra.security.web.webauthn.api.PublicKeyCredential;
import infra.security.web.webauthn.api.PublicKeyCredentialRequestOptions;
import infra.security.web.webauthn.api.TestAuthenticationAssertionResponses;
import infra.security.web.webauthn.api.TestPublicKeyCredentialRequestOptions;
import infra.security.web.webauthn.api.TestPublicKeyCredentialUserEntities;
import infra.security.web.webauthn.api.TestPublicKeyCredentials;
import infra.security.web.webauthn.management.RelyingPartyAuthenticationRequest;
import infra.security.web.webauthn.management.WebAuthnRelyingPartyOperations;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;

class WebAuthnAuthenticationProviderTests {

  @Test
  void authenticateWhenSuccessThenIssuesFactor() {
    WebAuthnRelyingPartyOperations operations = mock(WebAuthnRelyingPartyOperations.class);
    UserDetailsService users = mock(UserDetailsService.class);
    PublicKeyCredentialRequestOptions options = TestPublicKeyCredentialRequestOptions.create().build();
    AuthenticatorAssertionResponse response = TestAuthenticationAssertionResponses
            .createAuthenticatorAssertionResponse()
            .build();
    PublicKeyCredential<AuthenticatorAssertionResponse> credentials = TestPublicKeyCredentials
            .createPublicKeyCredential(response)
            .build();
    Authentication request = new WebAuthnAuthenticationRequestToken(
            new RelyingPartyAuthenticationRequest(options, credentials));
    WebAuthnAuthenticationProvider provider = new WebAuthnAuthenticationProvider(operations, users);
    given(users.loadUserByUsername(any())).willReturn(PasswordEncodedUser.user());
    given(operations.authenticate(any())).willReturn(TestPublicKeyCredentialUserEntities.userEntity().build());
    Authentication result = provider.authenticate(request);
    SecurityAssertions.assertThat(result).hasAuthority(FactorGrantedAuthority.WEBAUTHN_AUTHORITY);
  }

}
