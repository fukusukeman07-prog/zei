import responses

from src.crowdstrike import CrowdStrikeClient


@responses.activate
def test_list_installed_applications_paginates():
    responses.add(
        responses.POST,
        "https://api.crowdstrike.com/oauth2/token",
        json={"access_token": "tok"},
        status=200,
    )
    responses.add(
        responses.GET,
        "https://api.crowdstrike.com/discover/combined/applications/v1",
        json={
            "resources": [
                {"name": "7-Zip", "version": "22.01", "hostname": "PC-1", "host_ids": ["h1"]}
            ],
            "meta": {"pagination": {"after": "cursor-2"}},
        },
        status=200,
    )
    responses.add(
        responses.GET,
        "https://api.crowdstrike.com/discover/combined/applications/v1",
        json={
            "resources": [
                {"name": "Zoom", "version": "5.16.0", "hostname": "PC-2", "host_ids": ["h2"]}
            ],
            "meta": {"pagination": {}},
        },
        status=200,
    )

    client = CrowdStrikeClient("https://api.crowdstrike.com", "id", "secret")
    apps = list(client.list_installed_applications())

    assert [a.name for a in apps] == ["7-Zip", "Zoom"]
    assert apps[0].hostname == "PC-1"
    assert apps[1].version == "5.16.0"


@responses.activate
def test_skips_resources_without_name():
    responses.add(
        responses.POST,
        "https://api.crowdstrike.com/oauth2/token",
        json={"access_token": "tok"},
        status=200,
    )
    responses.add(
        responses.GET,
        "https://api.crowdstrike.com/discover/combined/applications/v1",
        json={"resources": [{"version": "1.0"}], "meta": {"pagination": {}}},
        status=200,
    )

    client = CrowdStrikeClient("https://api.crowdstrike.com", "id", "secret")
    assert list(client.list_installed_applications()) == []
