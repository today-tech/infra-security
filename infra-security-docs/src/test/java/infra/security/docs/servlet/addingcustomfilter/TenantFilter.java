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

package infra.security.docs.servlet.addingcustomfilter;

// tag::snippet[]
import java.io.IOException;

import infra.web.Filter;
import infra.web.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.MockRequest;
import jakarta.servlet.MockResponse;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockResponse;

import infra.security.access.AccessDeniedException;

public class TenantFilter implements Filter {

	@Override
	public void doFilter(MockRequest servletRequest, MockResponse servletResponse, FilterChain filterChain) throws Exception {
		ServerHttpExchange request = (ServerHttpExchange) servletRequest;
		MockResponse response = (MockResponse) servletResponse;

		String tenantId = request.getHeader("X-Tenant-Id"); // <1>
		boolean hasAccess = isUserAllowed(tenantId); // <2>
		if (hasAccess) {
			filterChain.doFilter(request); // <3>
			return;
		}
		throw new AccessDeniedException("Access denied"); // <4>
	}

	private boolean isUserAllowed(String tenantId) {
		return "some-tenant-id".equals(tenantId);
	}

}
// end::snippet[]
