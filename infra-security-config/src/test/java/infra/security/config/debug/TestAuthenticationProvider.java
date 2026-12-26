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

package infra.security.config.debug;

import infra.beans.factory.annotation.Autowired;
import infra.security.authentication.AuthenticationProvider;
import infra.security.core.Authentication;
import infra.security.core.AuthenticationException;
import infra.stereotype.Service;

/**
 * An {@link AuthenticationProvider} that has an {@link Autowired} constructor which is
 * necessary to recreate SEC-1885.
 *
 * @author Rob Winch
 *
 */
@Service("authProvider")
public class TestAuthenticationProvider implements AuthenticationProvider {

	@Autowired
	public TestAuthenticationProvider(AuthProviderDependency authProviderDependency) {
	}

	@Override
	public Authentication authenticate(Authentication authentication) throws AuthenticationException {
		throw new UnsupportedOperationException();
	}

	@Override
	public boolean supports(Class<?> authentication) {
		throw new UnsupportedOperationException();
	}

}
