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

package infra.security.docs.servlet.servletfiltersreview;

import java.io.IOException;

import infra.web.Filter;
import infra.web.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.MockRequest;
import jakarta.servlet.MockResponse;

/**
 * Demos FilterChain Usage.
 * @author Rob Winch
 */
public class FilterChainUsage implements Filter {

	// tag::dofilter[]
	@Override
	public void doFilter(MockRequest request, MockResponse response,
			FilterChain chain) throws Exception {
		// do something before the rest of the application
		chain.doFilter(request); // invoke the rest of the application
		// do something after the rest of the application
	}
	// end::dofilter[]
}
