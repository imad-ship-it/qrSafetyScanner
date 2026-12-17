"""Optional local browser smoke test with Playwright and installed Chrome."""
from threading import Thread
from werkzeug.serving import make_server
from playwright.sync_api import sync_playwright
from app import create_app


def check(browser, url):
    page = browser.new_page(viewport=dict(width=1140, height=900))
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto(url)
    page.screenshot(path="evaluation/dashboard.png")
    page.locator('#remember').check()
    page.select_option('#profile', label='University fees (demo)')
    page.set_input_files('#image',['demo/fees.png','demo/substitution.png'])
    page.locator('#upload button').click()
    page.get_by_text('Destination mismatch',exact=True).wait_for()
    assert page.locator('#history li').count()==2
    page.locator('.report').last.screenshot(path="evaluation/mismatch.png")
    page.set_viewport_size(dict(width=375,height=812))
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.locator('[data-panel=link]').click()
    page.fill('input[name=url]', 'https://example.org/fees')
    page.locator('#link button').click()
    page.get_by_text('Exact destination match',exact=True).wait_for()
    page.locator('#clear').click()
    assert page.locator('#history li').count()==0
    page.locator('[data-panel=camera]').click()
    page.locator('#start').click()
    page.locator('#snap:enabled').wait_for()
    page.locator('#snap').click()
    page.get_by_role('alert').wait_for()
    assert not errors, errors
    print('Browser checks passed')


if __name__ == '__main__':
    server = make_server('127.0.0.1',0,create_app())
    Thread(target=server.serve_forever,daemon=True).start()
    try:
        with sync_playwright() as api:
            browser = api.chromium.launch(channel='chrome', headless=True,
                args=['--use-fake-device-for-media-stream','--use-fake-ui-for-media-stream'])
            check(browser, f'http://127.0.0.1:{server.server_port}')
            browser.close()
    finally:
        server.shutdown()
