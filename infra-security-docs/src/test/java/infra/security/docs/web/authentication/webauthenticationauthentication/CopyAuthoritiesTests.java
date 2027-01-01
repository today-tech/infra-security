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

// Modifications Copyright 2026 - 2027 the TODAY authors.

package infra.security.docs.web.authentication.webauthenticationauthentication;

import org.junit.jupiter.api.Test;

import infra.security.authentication.AuthenticationManager;
import infra.security.authentication.SecurityAssertions;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.authentication.UsernamePasswordAuthenticationToken;
import infra.security.authentication.ott.OneTimeTokenAuthentication;
import infra.security.core.Authentication;
import infra.security.core.authority.AuthorityUtils;
import infra.security.core.authority.FactorGrantedAuthority;
import infra.security.core.context.SecurityContextHolder;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;

public class CopyAuthoritiesTests {
	@Test
	void toBuilderWhenApplyThenCopies() {
		UsernamePasswordAuthenticationToken previous = new UsernamePasswordAuthenticationToken("alice", "pass",
				AuthorityUtils.createAuthorityList(	FactorGrantedAuthority.PASSWORD_AUTHORITY));
		SecurityContextHolder.getContext().setAuthentication(previous);
		Authentication latest = new OneTimeTokenAuthentication("bob",
				AuthorityUtils.createAuthorityList(FactorGrantedAuthority.OTT_AUTHORITY));
		AuthenticationManager authenticationManager = mock(AuthenticationManager.class);
		given(authenticationManager.authenticate(any())).willReturn(latest);
		Authentication authenticationRequest = new TestingAuthenticationToken("user", "pass");
		// tag::infraSecurity[]
		Authentication lastestResult = authenticationManager.authenticate(authenticationRequest);
		Authentication previousResult = SecurityContextHolder.getContext().getAuthentication();
		if (previousResult != null && previousResult.isAuthenticated()) {
			lastestResult = lastestResult.toBuilder()
					.authorities((a) -> a.addAll(previous.getAuthorities()))
					.build();
		}
		// end::infraSecurity[]
		SecurityAssertions.assertThat(lastestResult).hasAuthorities(
				FactorGrantedAuthority.PASSWORD_AUTHORITY, FactorGrantedAuthority.OTT_AUTHORITY);
		SecurityContextHolder.clearContext();
	}
}
