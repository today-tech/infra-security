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

package infra.security.cas.web;

import org.junit.jupiter.api.Test;

import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.security.cas.ServiceProperties;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * Tests {@link CasGatewayResolverRequestMatcher}.
 *
 * @author Marcus da Coregio
 */
class CasGatewayResolverRequestMatcherTests {

	CasGatewayResolverRequestMatcher matcher = new CasGatewayResolverRequestMatcher(new ServiceProperties());

	@Test
	void constructorWhenServicePropertiesNullThenException() {
		assertThatIllegalArgumentException().isThrownBy(() -> new CasGatewayResolverRequestMatcher(null))
			.withMessage("serviceProperties is required");
	}

	@Test
	void matchesWhenAlreadyGatewayedThenReturnsFalse() {
		MockRequest request = new MockRequest();
		request.getSession().setAttribute("_const_cas_gateway_", "yes");
		boolean matches = this.matcher.matches(new MockServerHttpExchange(request));
		assertThat(matches).isFalse();
	}

	@Test
	void matchesWhenNotGatewayedThenReturnsTrue() {
		MockRequest request = new MockRequest();
		boolean matches = this.matcher.matches(new MockServerHttpExchange(request));
		assertThat(matches).isTrue();
	}

	@Test
	void matchesWhenNoSessionThenReturnsTrue() {
		MockRequest request = new MockRequest();
		request.setSession(null);
		boolean matches = this.matcher.matches(new MockServerHttpExchange(request));
		assertThat(matches).isTrue();
	}

	@Test
	void matchesWhenNotGatewayedAndCheckedAgainThenSavesAsGatewayedAndReturnsFalse() {
		MockRequest request = new MockRequest();
		boolean matches = this.matcher.matches(new MockServerHttpExchange(request));
		boolean secondMatch = this.matcher.matches(new MockServerHttpExchange(request));
		assertThat(matches).isTrue();
		assertThat(secondMatch).isFalse();
	}

}
