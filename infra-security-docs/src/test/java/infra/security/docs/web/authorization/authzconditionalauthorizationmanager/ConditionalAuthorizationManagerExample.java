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

package infra.security.docs.web.authorization.authzconditionalauthorizationmanager;

import java.util.function.Predicate;

import infra.security.authorization.AllRequiredFactorsAuthorizationManager;
import infra.security.authorization.AuthorizationManager;
import infra.security.authorization.ConditionalAuthorizationManager;
import infra.security.core.Authentication;
import infra.security.web.access.intercept.RequestAuthorizationContext;

public class ConditionalAuthorizationManagerExample {

	public void configure(MfaRepository mfaRepository) {
		// tag::conditionalAuthorizationManager[]
		Predicate<Authentication> whenUserHasMfa = (auth) -> mfaRepository.hasRegisteredMfa(auth.getName());
		AuthorizationManager<RequestAuthorizationContext> mfaRequired = AllRequiredFactorsAuthorizationManager
			.<RequestAuthorizationContext>builder()
			.requireFactor((f) -> f.passwordAuthority())
			.requireFactor((f) -> f.webauthnAuthority())
			.build();
		AuthorizationManager<RequestAuthorizationContext> manager = ConditionalAuthorizationManager.<RequestAuthorizationContext>when(whenUserHasMfa)
			.whenTrue(mfaRequired)
			.build();
		// end::conditionalAuthorizationManager[]
	}

	interface MfaRepository {

		boolean hasRegisteredMfa(String username);

	}

}
